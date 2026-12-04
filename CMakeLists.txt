cmake_minimum_required(VERSION 3.21)
project(omasecrets LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Core DBus)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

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
)
target_link_libraries(omasecrets-core PUBLIC Qt6::Core PkgConfig::SODIUM)
target_compile_options(omasecrets-core PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_library(omasecrets-service STATIC
  src/secretservice.cpp
  src/secretservice.h
)
target_link_libraries(omasecrets-service PUBLIC omasecrets-core Qt6::DBus)
target_compile_options(omasecrets-service PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_executable(omasecretsd src/daemonmain.cpp)
target_link_libraries(omasecretsd PRIVATE omasecrets-service Qt6::Core Qt6::DBus)
target_compile_options(omasecretsd PRIVATE -Wall -Wextra -Wpedantic -Werror)

include(GNUInstallDirs)
install(TARGETS omasecrets-core ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(TARGETS omasecretsd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES src/securebytes.h src/secretsessions.h src/vaultcipher.h src/vaultdocument.h src/vaultfile.h src/vaultsession.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/omasecrets)
