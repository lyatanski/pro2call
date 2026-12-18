add_executable(test_msrp test_msrp.c)
target_link_libraries(test_msrp PRIVATE msrp task)
add_test(NAME msrp COMMAND test_msrp)
