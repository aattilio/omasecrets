cmake_minimum_required(VERSION 3.21)
project(omasecrets LANGUAGES CXX)

option(OMASECRETS_BUILD_TESTS "Build Omasecrets migration tests" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Core DBus Gui Qml Quick QuickControls2 Network)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(FONTCONFIG REQUIRED IMPORTED_TARGET fontconfig)

add_library(omasecrets-core STATIC
  src/securebytes.cpp
  src/securebytes.h
  src/secretsessions.cpp
  src/secretsessions.h
  src/vaultdocument.cpp
  src/vaultdocument.h
  src/vaultsession.cpp
  src/vaultsession.h
  src/vaultfile.cpp
  src/vaultfile.h
  src/vaultcipher.cpp
  src/vaultcipher.h
  src/gnomekeyringmigration.cpp
  src/gnomekeyringmigration.h
  src/legacyserviceimport.cpp
  src/legacyserviceimport.h
  src/legacyvaults.cpp
  src/legacyvaults.h
  src/rosecmigration.cpp
  src/rosecmigration.h
  src/vaultlocation.cpp
  src/vaultlocation.h
)
target_link_libraries(omasecrets-core PUBLIC Qt6::Core OpenSSL::Crypto PkgConfig::SODIUM)
target_include_directories(omasecrets-core PUBLIC src)
target_compile_options(omasecrets-core PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_library(omasecrets-service STATIC
  src/secretservice.cpp
  src/secretservice.h
  src/secretvalue.cpp
  src/secretvalue.h
)
target_link_libraries(omasecrets-service PUBLIC omasecrets-core Qt6::DBus)
target_compile_options(omasecrets-service PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_executable(omasecretsd src/daemonmain.cpp)
target_link_libraries(omasecretsd PRIVATE omasecrets-service Qt6::Core Qt6::DBus)
target_compile_options(omasecretsd PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_executable(omasecrets-unlock
  src/unlockmain.cpp
  src/theme.cpp
  src/theme.h
  src/unlockcontroller.cpp
  src/unlockcontroller.h
  src/UnlockWindow.qml
  src/unlock.qrc
)
target_link_libraries(omasecrets-unlock PRIVATE
  Qt6::Core Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus
  PkgConfig::SODIUM PkgConfig::FONTCONFIG)
target_compile_options(omasecrets-unlock PRIVATE -Wall -Wextra -Wpedantic -Werror)

if(OMASECRETS_BUILD_TESTS)
  find_package(Qt6 REQUIRED COMPONENTS Test)
  find_program(DBUS_RUN_SESSION dbus-run-session REQUIRED)
  find_program(DBUS_CALLER gdbus REQUIRED)
  find_program(SECRET_TOOL secret-tool REQUIRED)
  enable_testing()
  add_executable(omasecrets-migration-tests tests/test_vault_migration.cpp)
  target_link_libraries(omasecrets-migration-tests PRIVATE
    omasecrets-service Qt6::Core Qt6::DBus Qt6::Test OpenSSL::Crypto PkgConfig::SODIUM)
  target_compile_options(omasecrets-migration-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME omasecrets-migration
    COMMAND ${DBUS_RUN_SESSION} -- $<TARGET_FILE:omasecrets-migration-tests>)
  set_tests_properties(omasecrets-migration PROPERTIES
    TIMEOUT 30
    ENVIRONMENT OMASECRETS_TEST_DISABLE_UNLOCK_UI=1)
  add_test(NAME omasecrets-secret-service
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/secret-tool-smoke.sh
            $<TARGET_FILE:omasecretsd> ${DBUS_CALLER} ${SECRET_TOOL})
  set_tests_properties(omasecrets-secret-service PROPERTIES TIMEOUT 30)

  add_executable(omasecrets-theme-tests tests/test_theme.cpp src/theme.cpp)
  target_include_directories(omasecrets-theme-tests PRIVATE src)
  target_link_libraries(omasecrets-theme-tests PRIVATE
    Qt6::Core Qt6::Gui Qt6::Network Qt6::Test PkgConfig::FONTCONFIG)
  target_compile_options(omasecrets-theme-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME omasecrets-theme COMMAND omasecrets-theme-tests)
  set_tests_properties(omasecrets-theme PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)
endif()

include(GNUInstallDirs)
install(TARGETS omasecretsd omasecrets-unlock RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/omasecrets)
install(FILES DESIGN.md DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(FILES share/org.freedesktop.secrets.service
  DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)
install(FILES share/org.omarchy.SecretsDaemon.service
  DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)
install(FILES share/org.freedesktop.impl.portal.desktop.omasecrets.service
  DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)
install(FILES share/org.omarchy.SecretsUnlock.service
  DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)
install(FILES share/omasecrets.portal
  DESTINATION ${CMAKE_INSTALL_DATADIR}/xdg-desktop-portal/portals)
