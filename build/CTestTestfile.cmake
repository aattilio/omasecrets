# CMake generated Testfile for 
# Source directory: /home/kairosci/prwork/sync/omasecrets
# Build directory: /home/kairosci/prwork/sync/omasecrets/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test("omasecrets-migration" "/usr/bin/dbus-run-session" "--" "/home/kairosci/prwork/sync/omasecrets/build/omasecrets-migration-tests")
set_tests_properties("omasecrets-migration" PROPERTIES  _CMAKE_TEST_BUILD_DEPENDS "/home/kairosci/prwork/sync/omasecrets/build/omasecrets-migration-tests" _BACKTRACE_TRIPLES "/home/kairosci/prwork/sync/omasecrets/CMakeLists.txt;82;add_test;/home/kairosci/prwork/sync/omasecrets/CMakeLists.txt;0;")
add_test("omasecrets-secret-service" "/home/kairosci/prwork/sync/omasecrets/tests/secret-tool-smoke.sh" "/home/kairosci/prwork/sync/omasecrets/build/omasecretsd" "/usr/bin/gdbus" "/usr/bin/secret-tool")
set_tests_properties("omasecrets-secret-service" PROPERTIES  TIMEOUT "30" _CMAKE_TEST_BUILD_DEPENDS "/home/kairosci/prwork/sync/omasecrets/build/omasecretsd" _BACKTRACE_TRIPLES "/home/kairosci/prwork/sync/omasecrets/CMakeLists.txt;84;add_test;/home/kairosci/prwork/sync/omasecrets/CMakeLists.txt;0;")
add_test("omasecrets-theme" "/home/kairosci/prwork/sync/omasecrets/build/omasecrets-theme-tests")
set_tests_properties("omasecrets-theme" PROPERTIES  ENVIRONMENT "QT_QPA_PLATFORM=offscreen" _CMAKE_TEST_BUILD_DEPENDS "/home/kairosci/prwork/sync/omasecrets/build/omasecrets-theme-tests" _BACKTRACE_TRIPLES "/home/kairosci/prwork/sync/omasecrets/CMakeLists.txt;94;add_test;/home/kairosci/prwork/sync/omasecrets/CMakeLists.txt;0;")
