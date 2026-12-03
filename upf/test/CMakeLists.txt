add_executable(test_upf test_upf.c)
target_link_libraries(test_upf PRIVATE upf pfcp task)
add_test(NAME upf COMMAND test_upf)
