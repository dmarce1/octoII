// Provisional identity of one record of a stage protocol. Fixed 64 bytes with
// explicit little-endian encoding. The bytes name no version, destination or
// payload. docs/coord_forest.md gives the layout and its limits.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <type_traits>
#include <utility>

namespace coord::wire {

enum class Op : std::uint8_t {
    trace = 1,
    flux = 2,
    migrate = 3,
    rate = 4,
    rateCheck = 5,
    prefix = 6,
    finalFold = 7,
    postLift = 8,
    admission = 9,
    vote = 10,
    ready = 11,
    effectAck = 12,
    writerStatus = 13
};

enum class Status : std::uint8_t { success = 0, numericalReject = 1, protocolFault = 2 };

enum class Dt : std::uint8_t { undefined = 0, prescribed = 1, selected = 2 };

constexpr std::uint8_t lastStage = 2, noStage = 255;

// Bits 2 and 3 hold Dt. Bits 4 to 7 are reserved and must be zero.
constexpr std::uint8_t ratePresent = 1, thetaPresent = 2;

constexpr std::uint8_t makeFlags(bool rate, bool theta, Dt dt) {
    return static_cast<std::uint8_t>((rate ? ratePresent : 0) | (theta ? thetaPresent : 0) |
        (static_cast<unsigned>(dt) << 2));
}

// Slot is the index of the sender in the roster that both sides agreed on.
// Count is a number of records, never bytes. Only the receiver knows which
// slot and count it expects.
struct Key {
    std::uint64_t run = 0, epoch = 0, acceptedGeneration = 0, dtBits = 0, attempt = 0, round = 0;
    std::uint32_t step = 0, slot = 0, count = 0;
    Op op{};    // Zero is not an operation, so a default key never validates.
    std::uint8_t stage = noStage;
    Status status = Status::success;
    std::uint8_t flags = 0;

    bool operator==(Key const &) const = default;
};

constexpr std::size_t keyBytes = 64;
using KeyBytes = std::array<std::byte, keyBytes>;

static_assert(sizeof(Key) == keyBytes && std::is_trivially_copyable_v<Key> &&
    std::is_standard_layout_v<Key> && std::has_unique_object_representations_v<Key>);
static_assert(offsetof(Key, run) == 0 && offsetof(Key, epoch) == 8 &&
    offsetof(Key, acceptedGeneration) == 16 && offsetof(Key, dtBits) == 24 &&
    offsetof(Key, attempt) == 32 && offsetof(Key, round) == 40 && offsetof(Key, step) == 48 &&
    offsetof(Key, slot) == 52 && offsetof(Key, count) == 56 && offsetof(Key, op) == 60 &&
    offsetof(Key, stage) == 61 && offsetof(Key, status) == 62 && offsetof(Key, flags) == 63);

// Leaves out unchanged and returns false when the value is not representable.
template <class T>
[[nodiscard]] constexpr bool narrow(T value, std::uint32_t &out) {
    if (!std::in_range<std::uint32_t>(value)) return false;
    out = static_cast<std::uint32_t>(value);
    return true;
}

namespace detail {

template <class T>
constexpr void put(std::byte *out, T value) {
    for (std::size_t i = 0; i < sizeof(T); ++i)
        out[i] = static_cast<std::byte>((value >> (8 * i)) & 0xff);
}

template <class T>
constexpr T get(std::byte const *in) {
    T value = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i)
        value |= static_cast<T>(std::to_integer<T>(in[i]) << (8 * i));
    return value;
}

}    // namespace detail

constexpr void encode(Key const &key, std::span<std::byte, keyBytes> bytes) {
    std::byte *const out = bytes.data();
    detail::put(out, key.run);
    detail::put(out + 8, key.epoch);
    detail::put(out + 16, key.acceptedGeneration);
    detail::put(out + 24, key.dtBits);
    detail::put(out + 32, key.attempt);
    detail::put(out + 40, key.round);
    detail::put(out + 48, key.step);
    detail::put(out + 52, key.slot);
    detail::put(out + 56, key.count);
    out[60] = static_cast<std::byte>(key.op);
    out[61] = static_cast<std::byte>(key.stage);
    out[62] = static_cast<std::byte>(key.status);
    out[63] = static_cast<std::byte>(key.flags);
}

// Keeps unknown codes as they arrived. Call validate before any use.
constexpr Key decode(std::span<std::byte const, keyBytes> bytes) {
    std::byte const *const in = bytes.data();
    Key key;
    key.run = detail::get<std::uint64_t>(in);
    key.epoch = detail::get<std::uint64_t>(in + 8);
    key.acceptedGeneration = detail::get<std::uint64_t>(in + 16);
    key.dtBits = detail::get<std::uint64_t>(in + 24);
    key.attempt = detail::get<std::uint64_t>(in + 32);
    key.round = detail::get<std::uint64_t>(in + 40);
    key.step = detail::get<std::uint32_t>(in + 48);
    key.slot = detail::get<std::uint32_t>(in + 52);
    key.count = detail::get<std::uint32_t>(in + 56);
    key.op = static_cast<Op>(in[60]);
    key.stage = std::to_integer<std::uint8_t>(in[61]);
    key.status = static_cast<Status>(in[62]);
    key.flags = std::to_integer<std::uint8_t>(in[63]);
    return key;
}

// Every value except none refuses the key. Unspecified marks a combination
// that has no meaning yet. None does not admit a record, because the state of
// the receiver is not known here.
enum class Fault : std::uint8_t {
    none,
    op,
    stage,
    status,
    flags,
    rate,
    theta,
    dtState,
    dtBits,
    unspecified
};

[[nodiscard]] constexpr Fault validate(Key const &key) {
    if (key.op < Op::trace || key.op > Op::writerStatus) return Fault::op;
    bool const control = key.op >= Op::admission;
    bool const migration = key.op == Op::migrate;
    bool const rates = key.op == Op::rate || key.op == Op::rateCheck;
    bool const folds = key.op == Op::prefix || key.op == Op::finalFold;
    bool const success = key.status == Status::success;
    bool open = false;

    if (key.stage == noStage) {
        if (!control && !migration) return Fault::stage;
    } else if (key.stage > lastStage) {
        return Fault::stage;
    } else {
        open = migration;
    }

    if (key.status > Status::protocolFault) return Fault::status;
    if (key.status == Status::protocolFault && !control) return Fault::status;

    if (key.flags & 0xf0) return Fault::flags;
    bool const rate = key.flags & ratePresent, theta = key.flags & thetaPresent;
    if (rates ? success && !rate : rate) return Fault::rate;
    if (folds) {
        if (success && !theta) return Fault::theta;
    } else if (key.op == Op::postLift) {
        open |= success && !theta;
    } else if (theta) {
        return Fault::theta;
    }

    unsigned const dt = key.flags >> 2;
    if (dt > static_cast<unsigned>(Dt::selected)) return Fault::dtState;
    if (dt == static_cast<unsigned>(Dt::undefined)) {
        open |= key.dtBits != 0 || (!control && !migration && !rates);
    } else {
        // Positive and finite, tested on the bits. Zero wraps to the maximum.
        static_assert(std::numeric_limits<double>::is_iec559);
        constexpr std::uint64_t infinity = 0x7ff0000000000000;
        if (key.dtBits - 1 >= infinity - 1) return Fault::dtBits;
        if (dt == static_cast<unsigned>(Dt::selected)) {
            if (key.op == Op::rate) return Fault::dtState;
            open |= key.op == Op::rateCheck;
        }
        open |= migration;
    }
    return open ? Fault::unspecified : Fault::none;
}

}    // namespace coord::wire
