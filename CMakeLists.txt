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

add_library(aegis_storage STATIC
    src/core/app_storage.cpp
    src/core/app_storage.h
    src/core/auth_service.cpp
    src/core/auth_service.h
    src/core/auth_types.h
    src/database/auth_transaction.cpp
    src/database/auth_transaction.h
    src/security/auth_policy.cpp
    src/security/auth_policy.h
    src/crypto/password_hasher.cpp
    src/crypto/password_hasher.h
    src/database/database.cpp
    src/database/database.h
    src/database/schema.cpp
    src/database/schema.h
    src/security/private_directory.cpp
    src/security/private_directory.h
)
target_include_directories(aegis_storage PUBLIC src)
target_link_libraries(aegis_storage PUBLIC Qt6::Sql PkgConfig::SODIUM)

add_executable(AegisAuth src/main.cpp)
target_link_libraries(AegisAuth PRIVATE aegis_ui aegis_storage)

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

    add_executable(storage_test tests/storage_test.cpp)
    target_link_libraries(storage_test PRIVATE aegis_storage)
    foreach(scenario IN ITEMS create reopen constraints duplicate foreign_keys history
            open_errors rollback io_errors passwords salt_pepper restart
            missing_pepper damaged_pepper unsafe_pepper
            ascii_unique interrupted_pepper concurrent_pepper)
        add_test(NAME storage.${scenario} COMMAND storage_test ${scenario})
        set_tests_properties(storage.${scenario} PROPERTIES TIMEOUT 30)
    endforeach()

    add_executable(startup_test tests/startup_test.cpp)
    target_link_libraries(startup_test PRIVATE aegis_storage)
    add_dependencies(startup_test AegisAuth)
    add_test(NAME startup.instance_lock COMMAND startup_test $<TARGET_FILE:AegisAuth>)
    set_tests_properties(startup.instance_lock PROPERTIES TIMEOUT 20)

    add_executable(auth_test tests/auth_test.cpp)
    target_link_libraries(auth_test PRIVATE aegis_storage)
    foreach(scenario IN ITEMS setup competing_setup registration login lockout throttle
            password_change permissions administration last_admin audit atomicity migration
            migrate_locked migration_rollback deleted_identity revoked_privileges)
        add_test(NAME auth.${scenario} COMMAND auth_test ${scenario})
        set_tests_properties(auth.${scenario} PROPERTIES TIMEOUT 30)
    endforeach()
endif()
