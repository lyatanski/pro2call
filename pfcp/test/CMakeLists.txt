add_executable(test_pfcp test_pfcp.c)
target_link_libraries(test_pfcp PRIVATE pfcp)
add_test(NAME pfcp COMMAND test_pfcp)

add_executable(test_pfcp_msg test_pfcp_msg.c)
target_link_libraries(test_pfcp_msg PRIVATE pfcp)
add_test(NAME pfcp_msg COMMAND test_pfcp_msg)

add_executable(test_pfcp_ie test_pfcp_ie.c)
target_link_libraries(test_pfcp_ie PRIVATE pfcp)
add_test(NAME pfcp_ie COMMAND test_pfcp_ie)
