add_executable(check_fld_cosmology
  tests/fld_cosmology.cpp src/constants.cpp src/random.cpp src/planck.cpp)
target_compile_options(check_fld_cosmology PRIVATE ${CXX_FLAGS})
target_link_libraries(check_fld_cosmology PRIVATE
  fld_euler amr_hydro dark_matter gravity ${OCTOII_STACKTRACE_LIBRARY})

add_test(NAME FldCosmology.Serial COMMAND check_fld_cosmology
  --hpx:threads=1 --hpx:use-process-mask)
set_tests_properties(FldCosmology.Serial PROPERTIES PROCESSORS 1 TIMEOUT 120
  ENVIRONMENT "APEX_DISABLE=1;OCTOII_CUDA=0;OCTOII_TEST_SITES=1")

if(OCTOII_AMR_LAUNCHER)
  add_test(NAME AmrDistributed.FldCosmology COMMAND ${amr_launcher}
    $<TARGET_FILE:check_fld_cosmology> ${amr_hpx_options})
  set_tests_properties(AmrDistributed.FldCosmology PROPERTIES PROCESSORS 2 TIMEOUT 240
    ENVIRONMENT "APEX_DISABLE=1;OCTOII_CUDA=0;OCTOII_TEST_SITES=2")
endif()
