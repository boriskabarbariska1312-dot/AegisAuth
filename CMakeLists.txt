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
    src/ui/credentials_form.cpp
    src/ui/credentials_form.h
    src/ui/dashboard.cpp
    src/ui/report_view.cpp
    src/ui/report_view.h
    src/ui/service_runner.cpp
    src/ui/service_runner.h
    src/ui/widgets.cpp
    src/ui/widgets.h
)
target_include_directories(aegis_ui PUBLIC src)
target_link_libraries(aegis_ui PUBLIC Qt6::Widgets)
qt_add_resources(aegis_ui styles
    PREFIX "/"
    BASE resources
    FILES resources/styles/main.qss
          resources/icons/app.svg
          resources/icons/check.svg
          resources/icons/down.svg
          resources/icons/download.svg
          resources/icons/exit.svg
          resources/icons/history.svg
          resources/icons/journal.svg
          resources/icons/lock.svg
          resources/icons/overview.svg
          resources/icons/profile.svg
          resources/icons/refresh.svg
          resources/icons/shield.svg
          resources/icons/users.svg
)

add_library(aegis_storage STATIC
    src/core/app_storage.cpp
    src/core/app_storage.h
    src/core/auth_service.cpp
    src/core/auth_service.h
    src/core/auth_types.h
    src/core/reports.h
    src/core/reports.cpp
    src/core/report_service.cpp
    src/database/report_query.cpp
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

target_link_libraries(aegis_ui PUBLIC aegis_storage)

add_executable(AegisAuth src/main.cpp)
target_link_libraries(AegisAuth PRIVATE aegis_ui)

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
    # Ошибки системных вызовов воспроизводятся только в тестовом исполняемом файле.
    target_link_options(storage_test PRIVATE "LINKER:--wrap=renameat2" "LINKER:--wrap=linkat")
    foreach(scenario IN ITEMS create reopen constraints duplicate foreign_keys history
            open_errors rollback io_errors passwords salt_pepper restart
            missing_pepper damaged_pepper unsafe_pepper
            ascii_unique interrupted_pepper concurrent_pepper
            link_pepper link_crash link_errors link_concurrent)
        add_test(NAME storage.${scenario} COMMAND storage_test ${scenario})
        set_tests_properties(storage.${scenario} PROPERTIES TIMEOUT 30)
    endforeach()

    add_executable(startup_test tests/startup_test.cpp)
    target_link_libraries(startup_test PRIVATE aegis_storage)
    add_dependencies(startup_test AegisAuth)
    add_test(NAME startup.instance_lock COMMAND startup_test $<TARGET_FILE:AegisAuth>)
    set_tests_properties(startup.instance_lock PROPERTIES TIMEOUT 20)

    find_package(Qt6 REQUIRED COMPONENTS Test)
    add_executable(gui_test tests/gui_test.cpp)
    target_link_libraries(gui_test PRIVATE aegis_ui Qt6::Test)
    foreach(scenario IN ITEMS setup signup admin revocation dialog shutdown recovery)
        add_test(NAME gui.${scenario} COMMAND gui_test ${scenario})
        set_tests_properties(gui.${scenario} PROPERTIES TIMEOUT 25 ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    endforeach()

    add_executable(report_test tests/report_test.cpp)
    target_link_libraries(report_test PRIVATE aegis_storage)
    foreach(scenario IN ITEMS scope formats escaping pages aggregation)
        add_test(NAME report.${scenario} COMMAND report_test ${scenario})
        set_tests_properties(report.${scenario} PROPERTIES TIMEOUT 30)
    endforeach()

    add_executable(auth_test tests/auth_test.cpp)
    target_link_libraries(auth_test PRIVATE aegis_storage)
    foreach(scenario IN ITEMS setup competing_setup registration login lockout throttle
            password_change permissions administration last_admin audit atomicity migration
            migrate_locked migrate_attempts migration_rollback deleted_identity revoked_privileges)
        add_test(NAME auth.${scenario} COMMAND auth_test ${scenario})
        set_tests_properties(auth.${scenario} PROPERTIES TIMEOUT 30)
    endforeach()
endif()

function(aegis_web target)
    qt_add_resources(${target} ${target}_web PREFIX "/" BASE resources
        FILES resources/web/index.html resources/web/css/main.css resources/web/js/app.js
              resources/icons/shield.svg resources/icons/app.svg
              resources/icons/profile.svg
              resources/icons/lock.svg
              resources/icons/journal.svg
              resources/icons/check.svg
              resources/icons/overview.svg
              resources/icons/users.svg
              resources/icons/history.svg)
endfunction()

option(AEGIS_SERVER "Собирать сервер AegisAuth" ON)
option(AEGIS_CLOUD "Собирать отдельный сервер Drogon за доверенным прокси" OFF)
if(AEGIS_SERVER OR AEGIS_CLOUD)
    find_package(Qt6 6.10 REQUIRED COMPONENTS Network)
    add_library(aegis_server STATIC
        src/database/server_store.cpp
        src/server/sessions/sessions.cpp
        src/server/api/service.cpp
        src/server/api/report.cpp
    )
    target_sources(aegis_server PRIVATE src/server/http/protocol.cpp src/server/owner.cpp)
    target_link_libraries(aegis_server PUBLIC aegis_storage Qt6::Network)
endif()

if(AEGIS_SERVER)
    find_package(Qt6 6.10 REQUIRED COMPONENTS HttpServer)
    add_executable(AegisAuthServer
        src/server/main.cpp
        src/server/http/https.cpp
        src/server/http/https.h
    )
    target_link_libraries(AegisAuthServer PRIVATE aegis_server Qt6::Network Qt6::HttpServer)
    aegis_web(AegisAuthServer)
    if(BUILD_TESTING)
        add_executable(sessions_test tests/sessions_test.cpp)
        set_target_properties(sessions_test PROPERTIES AUTOMOC ON)
        target_link_libraries(sessions_test PRIVATE aegis_server Qt6::Test)
        add_test(NAME server.sessions COMMAND sessions_test)
        find_package(Python3 REQUIRED COMPONENTS Interpreter)
        add_test(NAME server.https COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/https_test.py $<TARGET_FILE:AegisAuthServer> -v)
        set_tests_properties(server.https PROPERTIES TIMEOUT 100)
    endif()
endif()

if(AEGIS_CLOUD)
    # В Ubuntu конфигурация DrogonConfig требует также заголовки всех необязательных СУБД.
    # Для динамической линковки нужны только публичные заголовки HTTP и их зависимости.
    find_path(DROGON_INCLUDE drogon/HttpAppFramework.h REQUIRED)
    find_path(JSONCPP_INCLUDE json/json.h PATH_SUFFIXES jsoncpp REQUIRED)
    find_library(DROGON_LIB drogon REQUIRED)
    find_library(TRANTOR_LIB trantor REQUIRED)
    add_executable(AegisAuthCloud src/server/cloud/main.cpp src/server/cloud/proxy.cpp
        src/server/cloud/diagnostics.cpp src/server/cloud/recovery.cpp)
    target_include_directories(AegisAuthCloud SYSTEM PRIVATE ${DROGON_INCLUDE} ${JSONCPP_INCLUDE})
    target_link_libraries(AegisAuthCloud PRIVATE aegis_server ${DROGON_LIB} ${TRANTOR_LIB})
    aegis_web(AegisAuthCloud)
    if(BUILD_TESTING)
        find_package(Python3 REQUIRED COMPONENTS Interpreter)
        add_test(NAME cloud.proxy COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/cloud_test.py $<TARGET_FILE:AegisAuthCloud> -v)
        set_tests_properties(cloud.proxy PROPERTIES TIMEOUT 100)
    endif()
endif()
