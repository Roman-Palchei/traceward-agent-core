cmake_minimum_required(VERSION 3.20)
project(traceward-agent-linux LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)
find_package(Protobuf REQUIRED)

# ---- protobuf: контракт спільний з сервером, .proto не редагується локально ----
set(TW_PROTO_DIR ${CMAKE_CURRENT_SOURCE_DIR}/proto)
set(TW_PROTO_FILES ${TW_PROTO_DIR}/channel.proto)

protobuf_generate_cpp(TW_PROTO_SRCS TW_PROTO_HDRS ${TW_PROTO_FILES})

# ---- sources ----
set(TW_SOURCES
    src/core/main.cpp
    src/core/settings.cpp

    src/infra/logger.cpp

    src/net/crypto.cpp
    src/net/tls.cpp
    src/net/frame.cpp
    src/net/certstore.cpp
    src/net/enroll.cpp
)

add_executable(traceward-agent ${TW_SOURCES} ${TW_PROTO_SRCS} ${TW_PROTO_HDRS})

target_include_directories(traceward-agent PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}          # згенеровані channel.pb.h
)

target_link_libraries(traceward-agent PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    protobuf::libprotobuf
    Threads::Threads
)

target_compile_options(traceward-agent PRIVATE -Wall -Wextra -Wpedantic)