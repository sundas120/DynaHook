cmake_minimum_required(VERSION 3.22)
project(dynahook_agent CXX)
set(CMAKE_CXX_STANDARD 17)
add_library(dynahook SHARED
  proto/agent_main.cpp
  native_hook/got_hook.cpp
  native_hook/inline_hook.cpp
  modules/handlers.cpp
  art_hook/art_hook.cpp)
target_link_libraries(dynahook log dl)
add_executable(dynahook_inject inject/ptrace_injector.cpp)
