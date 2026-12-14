cmake_minimum_required(VERSION 3.21)
project(AegisAuth LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Qt6 REQUIRED COMPONENTS Widgets Sql)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

add_library(aegis_ui OBJECT
    src/ui/main_window.cpp
    src/ui/main_window.h
)
target_include_directories(aegis_ui PUBLIC src)
target_link_libraries(aegis_ui PUBLIC Qt6::Widgets)
qt_add_resources(aegis_ui styles
    PREFIX "/"
    BASE resources
    FILES resources/styles/main.qss
)

add_executable(AegisAuth src/main.cpp)
target_link_libraries(AegisAuth PRIVATE aegis_ui Qt6::Sql PkgConfig::SODIUM)

include(CTest)
if(BUILD_TESTING)
    add_executable(dependencies_test tests/dependencies_test.cpp)
    target_link_libraries(dependencies_test PRIVATE Qt6::Sql PkgConfig::SODIUM)
    add_test(NAME dependencies COMMAND dependencies_test)

    add_executable(window_test tests/window_test.cpp)
    target_link_libraries(window_test PRIVATE aegis_ui)
    add_test(NAME window COMMAND window_test)
    set_tests_properties(window PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    set_tests_properties(dependencies window PROPERTIES TIMEOUT 10)
endif()
