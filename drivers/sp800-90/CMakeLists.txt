set(tf_psa_crypto_driver "sp800-90")

file(GLOB sp800-90_src_files RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} src/*.c)

include(${PROJECT_SOURCE_DIR}/drivers/driver.cmake)

foreach (target IN LISTS target_libraries)
    target_include_directories(${target}
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
endforeach(target)
