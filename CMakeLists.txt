cmake_minimum_required(VERSION 3.15)
project(paymos-sdk VERSION 1.0.2 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

add_library(paymos_sdk INTERFACE)
set_target_properties(paymos_sdk PROPERTIES EXPORT_NAME sdk)
add_library(paymos::sdk ALIAS paymos_sdk)

target_compile_features(paymos_sdk INTERFACE cxx_std_17)
target_include_directories(paymos_sdk INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

option(PAYMOS_BUILD_TESTS "Build Paymos SDK unit tests" ON)
if(PAYMOS_BUILD_TESTS)
    enable_testing()
    add_executable(paymos_sdk_tests tests/test_paymos.cpp)
    target_link_libraries(paymos_sdk_tests PRIVATE paymos::sdk)
    add_test(NAME paymos_sdk_tests COMMAND paymos_sdk_tests)
endif()

install(TARGETS paymos_sdk EXPORT paymos-sdk-targets)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT paymos-sdk-targets
    FILE paymos-sdk-targets.cmake
    NAMESPACE paymos::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/paymos-sdk
)

configure_package_config_file(
    cmake/paymos-sdk-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/paymos-sdk-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/paymos-sdk
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/paymos-sdk-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/paymos-sdk-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/paymos-sdk-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/paymos-sdk
)
