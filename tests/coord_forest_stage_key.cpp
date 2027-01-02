// Byte layout and permitted values of the stage key. No message is sent.
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <source_location>
#include <span>
#include <stdexcept>
#include <string>

#include "coord/forest_stage_key.hpp"

namespace {

using namespace coord::wire;

constexpr std::uint64_t half = 0x3fe0000000000000;    // The bits of 0.5.

void check(bool ok, std::source_location const where = std::source_location::current()) {
    if (!ok)
        throw std::runtime_error("Stage key check failed at line " + std::to_string(where.line()));
}

enum class Stages { required, absent, optional };

// A set of flag bytes below 16, one bit for each.
constexpr std::uint16_t flagSet(auto... flags) {
    return static_cast<std::uint16_t>((0u | ... | (1u << flags)));
}

// The flag bytes that each status permits, written out and not derived.
struct Rule {
    Op op;
    std::uint8_t code;
    Stages stages;
    std::uint8_t flags;    // One permitted value.
    std::uint16_t success, reject, fault;
};

constexpr std::uint16_t field = flagSet(4, 8), rates = flagSet(1, 5),
    ratesRejected = flagSet(0, 1, 4, 5), folds = flagSet(6, 10),
    foldsRejected = flagSet(4, 6, 8, 10), control = flagSet(0, 4, 8);

constexpr std::array<Rule, 13> rules{{
    {Op::trace, 1, Stages::required, 4, field, field, 0},
    {Op::flux, 2, Stages::required, 8, field, field, 0},
    {Op::migrate, 3, Stages::absent, 0, flagSet(0), flagSet(0), 0},
    {Op::rate, 4, Stages::required, 5, rates, ratesRejected, 0},
    {Op::rateCheck, 5, Stages::required, 1, rates, ratesRejected, 0},
    {Op::prefix, 6, Stages::required, 6, folds, foldsRejected, 0},
    {Op::finalFold, 7, Stages::required, 10, folds, foldsRejected, 0},
    {Op::postLift, 8, Stages::required, 6, folds, foldsRejected, 0},
    {Op::admission, 9, Stages::optional, 4, control, control, control},
    {Op::vote, 10, Stages::optional, 8, control, control, control},
    {Op::ready, 11, Stages::optional, 0, control, control, control},
    {Op::effectAck, 12, Stages::optional, 4, control, control, control},
    {Op::writerStatus, 13, Stages::optional, 8, control, control, control},
}};

// Keeps the time step bits consistent with the state in the flags.
constexpr Key withFlags(Key key, unsigned flags) {
    key.flags = static_cast<std::uint8_t>(flags);
    key.dtBits = flags & 0x0c ? half : 0;
    return key;
}

constexpr Key valid(Rule const &rule) {
    Key key;
    key.run = 31;
    key.epoch = 2;
    key.acceptedGeneration = 7;
    key.attempt = 24;
    key.round = 5;
    key.step = 15;
    key.slot = 3;
    key.count = 1;
    key.op = rule.op;
    key.stage = rule.stages == Stages::absent ? noStage : std::uint8_t{1};
    return withFlags(key, rule.flags);
}

// Encodes, compares one byte and decodes again.
void preserved(Key const &key, std::size_t offset, unsigned code) {
    KeyBytes bytes{};
    encode(key, bytes);
    check(std::to_integer<unsigned>(bytes[offset]) == code && decode(bytes) == key);
}

constexpr KeyBytes asBytes(std::array<std::uint8_t, keyBytes> const &values) {
    KeyBytes bytes{};
    for (std::size_t i = 0; i < keyBytes; ++i) bytes[i] = static_cast<std::byte>(values[i]);
    return bytes;
}

constexpr KeyBytes goldenBytes = asBytes({
    1, 0, 0, 0, 0, 0, 0, 0,
    2, 0, 0, 0, 0, 0, 0, 0,
    3, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0xe0, 0x3f,
    5, 0, 0, 0, 0, 0, 0, 0,
    6, 0, 0, 0, 0, 0, 0, 0,
    7, 0, 0, 0, 8, 0, 0, 0,
    9, 0, 0, 0, 4, 2, 0, 5,
});
constexpr Key goldenKey{1, 2, 3, half, 5, 6, 7, 8, 9, Op::rate, 2, Status::success, 5};

static_assert(decode(goldenBytes) == goldenKey && validate(goldenKey) == Fault::none);
static_assert([] {
    KeyBytes bytes{};
    encode(goldenKey, bytes);
    return bytes == goldenBytes;
}());

void layout() {
    KeyBytes sent{};
    encode(goldenKey, sent);
    check(sent == goldenBytes && decode(goldenBytes) == goldenKey);

    // Byte i holds i, which fixes every offset and the byte order. The codes
    // are unknown here, so this also shows that no byte is interpreted.
    Key key;
    key.run = 0x0706050403020100;
    key.epoch = 0x0f0e0d0c0b0a0908;
    key.acceptedGeneration = 0x1716151413121110;
    key.dtBits = 0x1f1e1d1c1b1a1918;
    key.attempt = 0x2726252423222120;
    key.round = 0x2f2e2d2c2b2a2928;
    key.step = 0x33323130;
    key.slot = 0x37363534;
    key.count = 0x3b3a3938;
    key.op = static_cast<Op>(0x3c);
    key.stage = 0x3d;
    key.status = static_cast<Status>(0x3e);
    key.flags = 0x3f;
    constexpr std::byte guard{0xa5};
    std::array<std::byte, keyBytes + 2> buffer;
    buffer.fill(guard);
    auto const window = std::span(buffer).subspan<1, keyBytes>();
    encode(key, window);
    check(buffer.front() == guard && buffer.back() == guard);
    for (std::size_t i = 0; i < keyBytes; ++i) check(window[i] == static_cast<std::byte>(i));
    check(decode(window) == key);

    KeyBytes ones;
    ones.fill(std::byte{0xff});
    Key const full = decode(ones);
    constexpr auto wide = std::numeric_limits<std::uint64_t>::max();
    constexpr auto narrowMax = std::numeric_limits<std::uint32_t>::max();
    check(full == Key{wide, wide, wide, wide, wide, wide, narrowMax, narrowMax, narrowMax,
        static_cast<Op>(255), 255, static_cast<Status>(255), 255});
    encode(full, sent);
    check(sent == ones);
}

void operations() {
    for (std::size_t i = 0; i < rules.size(); ++i) {
        Rule const &rule = rules[i];
        check(rule.code == i + 1 && static_cast<std::uint8_t>(rule.op) == rule.code);
        Key const key = valid(rule);
        check(validate(key) == Fault::none);
        preserved(key, 60, rule.code);
    }
}

// The byte layer keeps every code. Only validation refuses one.
void unknownCodes() {
    for (unsigned code = 0; code < 256; ++code) {
        auto const byte = static_cast<std::uint8_t>(code);
        Key key = valid(rules[0]);
        key.op = static_cast<Op>(byte);
        preserved(key, 60, code);
        check((validate(key) == Fault::op) == (code == 0 || code > 13));
        for (Rule const &rule : rules) {
            key = valid(rule);
            key.status = static_cast<Status>(byte);
            preserved(key, 62, code);
            bool const known = code < 2 || (code == 2 && rule.fault);
            check((validate(key) == Fault::status) == !known);
        }
        key = valid(rules[0]);
        key.stage = byte;
        preserved(key, 61, code);
        key = valid(rules[0]);
        key.flags = byte;
        preserved(key, 63, code);
    }
    check(validate(Key{}) == Fault::op);
}

void stages() {
    for (Rule const &rule : rules)
        for (unsigned stage = 0; stage < 256; ++stage) {
            Key key = valid(rule);
            key.stage = static_cast<std::uint8_t>(stage);
            Fault expected = Fault::stage;
            if (stage < 3)
                expected = rule.stages == Stages::absent ? Fault::unspecified : Fault::none;
            else if (stage == 255 && rule.stages != Stages::required)
                expected = Fault::none;
            check(validate(key) == expected);
        }
}

// Each time step state with the two presence bits apart and together.
void composedFlags() {
    struct Composed {
        bool rate, theta;
        Dt dt;
        std::uint8_t flags;
    };
    constexpr std::array<Composed, 12> table{{
        {false, false, Dt::undefined, 0}, {true, false, Dt::undefined, 1},
        {false, true, Dt::undefined, 2}, {true, true, Dt::undefined, 3},
        {false, false, Dt::prescribed, 4}, {true, false, Dt::prescribed, 5},
        {false, true, Dt::prescribed, 6}, {true, true, Dt::prescribed, 7},
        {false, false, Dt::selected, 8}, {true, false, Dt::selected, 9},
        {false, true, Dt::selected, 10}, {true, true, Dt::selected, 11},
    }};
    for (Composed const &made : table)
        check(makeFlags(made.rate, made.theta, made.dt) == made.flags);
    check(ratePresent == 1 && thetaPresent == 2);
}

// All flag bytes under each status, then the causes of chosen refusals.
void flagsAndStatus() {
    for (Rule const &rule : rules) {
        std::array const permitted{rule.success, rule.reject, rule.fault};
        for (unsigned status = 0; status < permitted.size(); ++status)
            for (unsigned flags = 0; flags < 256; ++flags) {
                Key key = withFlags(valid(rule), flags);
                key.status = static_cast<Status>(status);
                bool const ok = flags < 16 && ((permitted[status] >> flags) & 1);
                check((validate(key) == Fault::none) == ok);
                if (flags > 15 && permitted[status]) check(validate(key) == Fault::flags);
            }
        check(validate(withFlags(valid(rule), rule.flags | 0x0cu)) == Fault::dtState);
    }
    struct Refusal {
        Op op;
        unsigned flags;
        Fault cause;
    };
    for (auto const &[op, flags, cause] : std::array<Refusal, 15>{{
             {Op::trace, 0, Fault::unspecified}, {Op::trace, 5, Fault::rate},
             {Op::flux, 6, Fault::theta}, {Op::migrate, 4, Fault::unspecified},
             {Op::migrate, 8, Fault::unspecified}, {Op::rate, 4, Fault::rate},
             {Op::rate, 7, Fault::theta}, {Op::rate, 9, Fault::dtState},
             {Op::rateCheck, 9, Fault::unspecified}, {Op::prefix, 2, Fault::unspecified},
             {Op::finalFold, 4, Fault::theta}, {Op::postLift, 2, Fault::unspecified},
             {Op::postLift, 4, Fault::unspecified}, {Op::ready, 1, Fault::rate},
             {Op::vote, 2, Fault::theta}}}) {
        Key const key = valid(rules[static_cast<std::size_t>(op) - 1]);
        check(validate(withFlags(key, flags)) == cause);
    }
}

void timeSteps() {
    constexpr std::uint64_t sign = 0x8000000000000000, infinity = 0x7ff0000000000000;
    for (Rule const &rule : rules) {
        Key key = valid(rule);
        unsigned const values = key.flags & 3u;
        key = withFlags(key, values | 4);
        for (std::uint64_t bits : {std::uint64_t{0}, sign, sign | 1, sign | half, infinity,
                 infinity | 1, std::uint64_t{0x7ff8000000000000}, sign | infinity,
                 ~std::uint64_t{0}}) {
            key.dtBits = bits;
            check(validate(key) == Fault::dtBits);
        }
        // Smallest and largest subnormal, smallest normal and largest finite.
        for (std::uint64_t bits : {std::uint64_t{1}, std::uint64_t{0x000fffffffffffff},
                 std::uint64_t{0x0010000000000000}, infinity - 1}) {
            key.dtBits = bits;
            check(validate(key) ==
                (rule.op == Op::migrate ? Fault::unspecified : Fault::none));
        }
        // An undefined state with a value has no meaning yet.
        key = withFlags(key, values);
        key.dtBits = half;
        check(validate(key) == Fault::unspecified);
    }
}

template <class T>
void narrows(T value, bool fits) {
    constexpr std::uint32_t before = 0xdeadbeef;
    std::uint32_t out = before;
    check(narrow(value, out) == fits);
    check(out == (fits ? static_cast<std::uint32_t>(value) : before));
}

void narrowing() {
    constexpr std::uint64_t limit = 0xffffffff;
    narrows(std::uint64_t{0}, true);
    narrows(limit - 1, true);
    narrows(limit, true);
    narrows(limit + 1, false);
    narrows(std::numeric_limits<std::uint64_t>::max(), false);
    narrows(std::int64_t{0xffffffff}, true);
    narrows(std::int64_t{0x100000000}, false);
    narrows(std::numeric_limits<std::int64_t>::min(), false);
    narrows(std::numeric_limits<std::int32_t>::max(), true);
    narrows(-1, false);
}

// Validation knows no receiver. Both keys pass, although a receiver may have
// to refuse the status of the first and the slot and count of the second.
void limits() {
    Key key = valid(rules[10]);
    check(key.op == Op::ready);
    key.status = Status::numericalReject;
    check(validate(key) == Fault::none);
    key = valid(rules[0]);
    key.slot = key.count = std::numeric_limits<std::uint32_t>::max();
    check(validate(key) == Fault::none);
}

}    // namespace

int main() {
    layout();
    operations();
    unknownCodes();
    stages();
    composedFlags();
    flagsAndStatus();
    timeSteps();
    narrowing();
    limits();
}
