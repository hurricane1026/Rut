#include "rut/nginx/converter.h"
#include "rut/nginx/parser.h"
#include "safecpp/checked_index_range.h"
#include "test.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace {

const char* g_executable = nullptr;

struct RunResult {
    int status = -1;
    std::string out;
    std::string err;
};

bool write_file(const std::string& path, const std::string& contents) {
    const int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0) return false;
    size_t offset = 0u;
    while (offset < contents.size()) {
        const ssize_t count =
            write(fd,
                  contents.data() + offset,
                  rut::test::checked_test_difference<size_t>(contents.size(), offset));
        if (count > 0) {
            rut::test::add_test_count(offset, rut::test::checked_test_integer<size_t>(count));
            continue;
        }
        if (count < 0 && errno == EINTR) continue;
        close(fd);
        return false;
    }
    return close(fd) == 0;
}

std::string read_fd(int fd) {
    std::string result;
    lseek(fd, 0, SEEK_SET);
    char buffer[4096];
    for (;;) {
        const ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            result.append(buffer, static_cast<size_t>(count));
            continue;
        }
        if (count < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);
    return result;
}

bool wait_bounded(pid_t child, int* status) {
    timespec started{};
    clock_gettime(CLOCK_MONOTONIC, &started);
    for (;;) {
        const pid_t waited = waitpid(child, status, WNOHANG);
        if (waited == child) return true;
        if (waited < 0 && errno == EINTR) continue;
        if (waited < 0) return false;
        timespec now{};
        clock_gettime(CLOCK_MONOTONIC, &now);
        const time_t elapsed_seconds =
            rut::test::checked_test_difference<rut::i64>(now.tv_sec, started.tv_sec);
        const long elapsed_nanoseconds =
            rut::test::checked_test_difference<rut::i64>(now.tv_nsec, started.tv_nsec);
        if (elapsed_seconds > 5 || (elapsed_seconds == 5 && elapsed_nanoseconds >= 0)) {
            kill(child, SIGKILL);
            while (waitpid(child, status, 0) < 0 && errno == EINTR) {
            }
            return false;
        }
        usleep(1000);
    }
}

bool make_capture_files(int fds[2]) {
    char output_template[] = "/tmp/rut-nginx-convert-out-XXXXXX";
    char error_template[] = "/tmp/rut-nginx-convert-err-XXXXXX";
    fds[0] = mkstemp(output_template);
    fds[1] = mkstemp(error_template);
    if (fds[0] < 0 || fds[1] < 0) {
        unlink(output_template);
        unlink(error_template);
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        return false;
    }
    unlink(output_template);
    unlink(error_template);
    return true;
}

RunResult run_converter(const char* executable,
                        const char* format,
                        const std::string& input,
                        const std::string& path) {
    RunResult result;
    int capture[2]{};
    if (!make_capture_files(capture)) return result;
    const pid_t child = fork();
    if (child == 0) {
        if (dup2(capture[0], STDOUT_FILENO) < 0 || dup2(capture[1], STDERR_FILENO) < 0) _exit(126);
        close(capture[0]);
        close(capture[1]);
        execl(executable, executable, "--format", format, input.c_str(), nullptr);
        _exit(127);
    }
    if (child < 0) {
        close(capture[0]);
        close(capture[1]);
        return result;
    }
    wait_bounded(child, &result.status);
    result.out = read_fd(capture[0]);
    result.err = read_fd(capture[1]);
    (void)path;
    return result;
}

RunResult run_converter_to_file(const char* executable,
                                const char* format,
                                const std::string& input,
                                const std::string& output_path,
                                bool limit_output = false) {
    RunResult result;
    int error_pipe[2]{};
    if (pipe(error_pipe) != 0) return result;
    const pid_t child = fork();
    if (child == 0) {
        if (limit_output) {
            const struct rlimit limit{0, 0};
            if (setrlimit(RLIMIT_FSIZE, &limit) != 0) _exit(126);
            signal(SIGXFSZ, SIG_IGN);
        }
        const int output = open(output_path.c_str(), O_WRONLY);
        if (output < 0 || dup2(output, STDOUT_FILENO) < 0 || dup2(error_pipe[1], STDERR_FILENO) < 0)
            _exit(126);
        if (output >= 0) close(output);
        close(error_pipe[0]);
        close(error_pipe[1]);
        execl(executable, executable, "--format", format, input.c_str(), nullptr);
        _exit(127);
    }
    close(error_pipe[1]);
    if (child < 0) {
        close(error_pipe[0]);
        return result;
    }
    wait_bounded(child, &result.status);
    result.err = read_fd(error_pipe[0]);
    return result;
}

RunResult run_converter_to_broken_pipe(const char* executable,
                                       const char* format,
                                       const std::string& input) {
    RunResult result;
    int output_pipe[2]{};
    int error_pipe[2]{};
    if (pipe(output_pipe) != 0 || pipe(error_pipe) != 0) return result;
    const pid_t child = fork();
    if (child == 0) {
        if (dup2(output_pipe[1], STDOUT_FILENO) < 0 || dup2(error_pipe[1], STDERR_FILENO) < 0)
            _exit(126);
        close(output_pipe[0]);
        close(output_pipe[1]);
        close(error_pipe[0]);
        close(error_pipe[1]);
        execl(executable, executable, "--format", format, input.c_str(), nullptr);
        _exit(127);
    }
    close(output_pipe[0]);
    close(output_pipe[1]);
    close(error_pipe[1]);
    if (child < 0) {
        close(error_pipe[0]);
        return result;
    }
    wait_bounded(child, &result.status);
    result.err = read_fd(error_pipe[0]);
    return result;
}

RunResult run_converter_wrong_argc(const char* executable) {
    RunResult result;
    int capture[2]{};
    if (!make_capture_files(capture)) return result;
    const pid_t child = fork();
    if (child == 0) {
        if (dup2(capture[0], STDOUT_FILENO) < 0 || dup2(capture[1], STDERR_FILENO) < 0) _exit(126);
        close(capture[0]);
        close(capture[1]);
        execl(executable, executable, "--format", "server", nullptr);
        _exit(127);
    }
    if (child < 0) {
        close(capture[0]);
        close(capture[1]);
        return result;
    }
    wait_bounded(child, &result.status);
    result.out = read_fd(capture[0]);
    result.err = read_fd(capture[1]);
    return result;
}

std::string make_temp_dir() {
    char pattern[] = "/tmp/rut-nginx-convert-XXXXXX";
    char* path = mkdtemp(pattern);
    return path == nullptr ? std::string{} : std::string(path);
}

}  // namespace

TEST(nginx_convert, server_and_http_outputs_match_api_without_opening_access_log) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string server_path = directory + "/server.conf";
    const std::string access_path = directory + "/must-not-be-created.log";
    const std::string server_source =
        "server { listen 127.0.0.1:8080; location / { proxy_read_timeout 1s; "
        "proxy_pass http://127.0.0.1:9000; } }\n";
    const std::string http_source =
        "http { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_read_timeout 1s; "
        "proxy_pass http://127.0.0.1:9000; } } }\n";
    REQUIRE(write_file(server_path, server_source));
    const std::string http_path = directory + "/http.conf";
    REQUIRE(write_file(http_path, http_source));

    const auto server_parsed =
        rut::nginx::parse({server_source.data(), static_cast<rut::u32>(server_source.size())});
    REQUIRE(server_parsed);
    const auto server_lowered = rut::nginx::lower_to_rut(server_parsed.value());
    REQUIRE(server_lowered);
    const auto http_parsed = rut::nginx::parse_http_profile(
        {http_source.data(), static_cast<rut::u32>(http_source.size())});
    REQUIRE(http_parsed);
    const auto http_lowered = rut::nginx::lower_to_rut(http_parsed.value());
    REQUIRE(http_lowered);

    const RunResult server_run = run_converter(g_executable, "server", server_path, server_path);
    REQUIRE(WIFEXITED(server_run.status));
    CHECK_EQ(WEXITSTATUS(server_run.status), 0);
    CHECK(server_run.err.empty());
    CHECK(server_run.out == std::string(server_lowered.value().data, server_lowered.value().len));

    const RunResult http_run = run_converter(g_executable, "http", http_path, http_path);
    REQUIRE(WIFEXITED(http_run.status));
    CHECK_EQ(WEXITSTATUS(http_run.status), 0);
    CHECK(http_run.err.empty());
    CHECK(http_run.out == std::string(http_lowered.value().data, http_lowered.value().len));
    CHECK(access(access_path.c_str(), F_OK) != 0);
}

TEST(nginx_convert, exact_local_return_cli_body_capacity_boundaries) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const auto source_for_body = [](const std::string& body) {
        return std::string("server { listen 127.0.0.1:8080; location / { ") +
               "proxy_pass http://127.0.0.1:9000; } location = /healthz { return 200 \"" + body +
               "\"; } }\n";
    };

    for (const rut::u32 body_len : {1024u, rut::nginx::kMaxLocalReturnBodyLen}) {
        const std::string body(body_len, 'a');
        const std::string path = directory + "/body-" + std::to_string(body_len) + ".conf";
        REQUIRE(write_file(path, source_for_body(body)));
        const RunResult result = run_converter(g_executable, "server", path, path);
        REQUIRE(WIFEXITED(result.status));
        CHECK_EQ(WEXITSTATUS(result.status), 0);
        CHECK(result.err.empty());
        const size_t body_start = result.out.find(body);
        REQUIRE_NE(body_start, std::string::npos);
        CHECK_EQ(
            result.out.find(body, rut::test::checked_test_sum<size_t>(body_start, body.size())),
            std::string::npos);
    }

    const std::string oversized_body(rut::nginx::kMaxLocalReturnBodyLen + 1u, 'a');
    const std::string oversized_path = directory + "/body-oversized.conf";
    REQUIRE(write_file(oversized_path, source_for_body(oversized_body)));
    const RunResult rejected =
        run_converter(g_executable, "server", oversized_path, oversized_path);
    REQUIRE(WIFEXITED(rejected.status));
    CHECK_EQ(WEXITSTATUS(rejected.status), 1);
    CHECK(rejected.out.empty());
    CHECK(rejected.err.find(
              "return body must match the bounded 1..4093-byte safe quoted ASCII grammar") !=
          std::string::npos);
}

TEST(nginx_convert, access_log_off_cli_matches_server_output_without_log_declaration) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string server_source =
        "server { listen 127.0.0.1:8080; location / { proxy_pass http://127.0.0.1:9000; } }\n";
    const std::string http_source =
        "http { access_log off; server { listen 127.0.0.1:8080; location / { "
        "proxy_pass http://127.0.0.1:9000; } } }\n";
    const std::string complete_source = "events {}\n" + http_source;
    const std::string server_path = directory + "/server.conf";
    const std::string http_path = directory + "/off-http.conf";
    const std::string complete_path = directory + "/off-complete.conf";
    REQUIRE(write_file(server_path, server_source));
    REQUIRE(write_file(http_path, http_source));
    REQUIRE(write_file(complete_path, complete_source));

    const auto server_parsed =
        rut::nginx::parse({server_source.data(), static_cast<rut::u32>(server_source.size())});
    REQUIRE(server_parsed);
    const auto server_lowered = rut::nginx::lower_to_rut(server_parsed.value());
    REQUIRE(server_lowered);
    const std::string expected(server_lowered.value().data, server_lowered.value().len);

    for (const auto& invocation :
         {std::pair<const char*, std::string>{"http", http_path}, {"nginx-http", complete_path}}) {
        const RunResult result =
            run_converter(g_executable, invocation.first, invocation.second, invocation.second);
        REQUIRE(WIFEXITED(result.status));
        CHECK_EQ(WEXITSTATUS(result.status), 0);
        CHECK(result.err.empty());
        CHECK_EQ(result.out, expected);
        CHECK_EQ(result.out.find("accessLog {"), std::string::npos);
    }
}

TEST(nginx_convert, access_log_off_cli_rejects_unsupported_forms_without_stdout) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string server =
        "server { listen 127.0.0.1:8080; location / { proxy_pass http://127.0.0.1:9000; } }";
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"mixed", "http { log_format compat \"$request_length\"; access_log off; " + server + " }"},
        {"options", "http { access_log off buffer=32k; " + server + " }"},
        {"nested",
         "http { access_log off; server { access_log off; listen 127.0.0.1:8080; "
         "location / { proxy_pass http://127.0.0.1:9000; } } }"},
    };
    for (const auto& test_case : cases) {
        const std::string http_path = directory + "/" + test_case.first + ".conf";
        const std::string complete_path = directory + "/" + test_case.first + "-complete.conf";
        const std::string complete = "events {}\n" + test_case.second;
        REQUIRE(write_file(http_path, test_case.second));
        REQUIRE(write_file(complete_path, complete));
        for (const auto& invocation : {std::pair<const char*, std::string>{"http", http_path},
                                       {"nginx-http", complete_path}}) {
            const RunResult result =
                run_converter(g_executable, invocation.first, invocation.second, invocation.second);
            REQUIRE(WIFEXITED(result.status));
            CHECK_EQ(WEXITSTATUS(result.status), 1);
            CHECK(result.out.empty());
            CHECK(result.err.find(invocation.second + ":") == 0u);
        }
    }
}

TEST(nginx_convert, custom_proxy_hide_header_cli_matches_owned_server_output) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string source =
        "server { listen 127.0.0.1:8080; location / { proxy_hide_header x-Powered_by-9; "
        "proxy_pass http://127.0.0.1:9000; } }\n";
    const std::string path = directory + "/custom-hide.conf";
    REQUIRE(write_file(path, source));
    const auto parsed = rut::nginx::parse({source.data(), static_cast<rut::u32>(source.size())});
    REQUIRE(parsed);
    const auto lowered = rut::nginx::lower_to_rut(parsed.value());
    REQUIRE(lowered);
    const RunResult result = run_converter(g_executable, "server", path, path);
    REQUIRE(WIFEXITED(result.status));
    CHECK_EQ(WEXITSTATUS(result.status), 0);
    CHECK(result.err.empty());
    CHECK_EQ(result.out, std::string(lowered.value().data, lowered.value().len));
    CHECK_NE(result.out.find("x-Powered_by-9"), std::string::npos);

    const std::string access_path = directory + "/custom-access.log";
    const std::string http_source =
        "http { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_hide_header "
        "x-Powered_by-9; proxy_pass http://127.0.0.1:9000; } } }\n";
    const std::string http_path = directory + "/custom-http.conf";
    const std::string complete_path = directory + "/custom-complete.conf";
    const std::string complete_source = "events {}\n" + http_source;
    REQUIRE(write_file(http_path, http_source));
    REQUIRE(write_file(complete_path, complete_source));
    const auto http_parsed = rut::nginx::parse_http_profile(
        {http_source.data(), static_cast<rut::u32>(http_source.size())});
    REQUIRE(http_parsed);
    const auto http_lowered = rut::nginx::lower_to_rut(http_parsed.value());
    REQUIRE(http_lowered);
    const std::string http_expected(http_lowered.value().data, http_lowered.value().len);
    const auto complete_parsed = rut::nginx::parse_nginx_http_config(
        {complete_source.data(), static_cast<rut::u32>(complete_source.size())});
    REQUIRE(complete_parsed);
    const auto complete_lowered = rut::nginx::lower_to_rut(complete_parsed.value());
    REQUIRE(complete_lowered);
    CHECK_EQ(std::string(complete_lowered.value().data, complete_lowered.value().len),
             http_expected);
    for (const auto& invocation :
         {std::pair<const char*, std::string>{"http", http_path}, {"nginx-http", complete_path}}) {
        const RunResult wrapped =
            run_converter(g_executable, invocation.first, invocation.second, invocation.second);
        REQUIRE(WIFEXITED(wrapped.status));
        CHECK_EQ(WEXITSTATUS(wrapped.status), 0);
        CHECK(wrapped.err.empty());
        CHECK_EQ(wrapped.out, http_expected);
    }

    const std::string rejected_source =
        "server { listen 127.0.0.1:8080; location / { proxy_hide_header X-!; "
        "proxy_pass http://127.0.0.1:9000; } }\n";
    const std::string rejected_path = directory + "/rejected-hide.conf";
    REQUIRE(write_file(rejected_path, rejected_source));
    const RunResult rejected = run_converter(g_executable, "server", rejected_path, rejected_path);
    REQUIRE(WIFEXITED(rejected.status));
    CHECK_EQ(WEXITSTATUS(rejected.status), 1);
    CHECK(rejected.out.empty());
    CHECK(rejected.err.find(rejected_path + ":") == 0u);
    CHECK(rejected.err.find("proxy_hide_header name is outside the bounded header-name profile") !=
          std::string::npos);
}

TEST(nginx_convert, nginx_http_output_matches_complete_api_and_rejects_unsupported_envelopes) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string access_path = directory + "/must-not-be-created.log";
    const std::string source =
        "events {}\n"
        "http { log_format compat \"$request_length\"; access_log " +
        access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_read_timeout 1s; "
        "proxy_buffering on; proxy_pass http://127.0.0.1:9000; } } }\n";
    const std::string path = directory + "/complete.conf";
    REQUIRE(write_file(path, source));
    const auto diagnostic_prefix =
        [](const std::string& filename, const std::string& input, const std::string& token) {
            const size_t offset = input.find(token);
            if (offset == std::string::npos) return std::string{};
            const size_t newline = input.rfind('\n', offset);
            const size_t line_start = newline == std::string::npos
                                          ? 0u
                                          : rut::test::checked_test_sum<size_t>(newline, 1u);
            const auto line = rut::test::checked_test_sum<decltype(rut::Span::line)>(
                std::count(input.begin(),
                           input.begin() + rut::test::checked_test_integer<rut::i64>(offset),
                           '\n'),
                1u);
            const auto col = rut::test::checked_test_sum<decltype(rut::Span::col)>(
                rut::test::checked_test_difference<size_t>(offset, line_start), 1u);
            return filename + ":" + std::to_string(line) + ":" + std::to_string(col) + ": ";
        };
    const auto parsed =
        rut::nginx::parse_nginx_http_config({source.data(), static_cast<rut::u32>(source.size())});
    REQUIRE(parsed);
    const auto lowered = rut::nginx::lower_to_rut(parsed.value());
    REQUIRE(lowered);
    const RunResult converted = run_converter(g_executable, "nginx-http", path, path);
    REQUIRE(WIFEXITED(converted.status));
    CHECK_EQ(WEXITSTATUS(converted.status), 0);
    CHECK(converted.err.empty());
    CHECK(converted.out == std::string(lowered.value().data, lowered.value().len));
    CHECK(access(access_path.c_str(), F_OK) != 0);

    const RunResult old_http = run_converter(g_executable, "http", path, path);
    REQUIRE(WIFEXITED(old_http.status));
    CHECK_EQ(WEXITSTATUS(old_http.status), 1);
    CHECK(old_http.out.empty());
    CHECK(old_http.err.find(diagnostic_prefix(path, source, "events")) == 0u);
    CHECK(old_http.err.find("expected bounded http profile") != std::string::npos);

    const std::string unsupported_source =
        "events { worker_connections 64; }\n" + source.substr(source.find("http"));
    const std::string unsupported_path = directory + "/unsupported-complete.conf";
    REQUIRE(write_file(unsupported_path, unsupported_source));
    const RunResult unsupported =
        run_converter(g_executable, "nginx-http", unsupported_path, unsupported_path);
    REQUIRE(WIFEXITED(unsupported.status));
    CHECK_EQ(WEXITSTATUS(unsupported.status), 1);
    CHECK(unsupported.out.empty());
    CHECK(unsupported.err.find(
              diagnostic_prefix(unsupported_path, unsupported_source, "worker_connections")) == 0u);
    CHECK(unsupported.err.find("events directives are unsupported") != std::string::npos);

    const std::string unsupported_global_source = "worker_processes 1;\n" + source;
    const std::string unsupported_global_path = directory + "/unsupported-global.conf";
    REQUIRE(write_file(unsupported_global_path, unsupported_global_source));
    const RunResult unsupported_global =
        run_converter(g_executable, "nginx-http", unsupported_global_path, unsupported_global_path);
    REQUIRE(WIFEXITED(unsupported_global.status));
    CHECK_EQ(WEXITSTATUS(unsupported_global.status), 1);
    CHECK(unsupported_global.out.empty());
    CHECK(unsupported_global.err.find(diagnostic_prefix(
              unsupported_global_path, unsupported_global_source, "worker_processes")) == 0u);
    CHECK(unsupported_global.err.find("expected leading events block") != std::string::npos);

    const std::string unsupported_nested_source =
        "events {}\nhttp { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { add_header X-Test yes; } } }\n";
    const std::string unsupported_nested_path = directory + "/unsupported-nested.conf";
    REQUIRE(write_file(unsupported_nested_path, unsupported_nested_source));
    const RunResult unsupported_nested =
        run_converter(g_executable, "nginx-http", unsupported_nested_path, unsupported_nested_path);
    REQUIRE(WIFEXITED(unsupported_nested.status));
    CHECK_EQ(WEXITSTATUS(unsupported_nested.status), 1);
    CHECK(unsupported_nested.out.empty());
    CHECK(unsupported_nested.err.find(diagnostic_prefix(
              unsupported_nested_path, unsupported_nested_source, "add_header")) == 0u);
    CHECK(unsupported_nested.err.find("unknown location directive") != std::string::npos);
}

TEST(nginx_convert_issue621, converts_explicit_buffering_custom_hide_timeout_cli_profile) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string access_path = directory + "/access.log";
    const std::string explicit_source =
        "events {}\nhttp { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_hide_header X-A; "
        "proxy_buffering on; proxy_read_timeout 1s; proxy_pass http://127.0.0.1:9000; } } }\n";
    const std::string omitted_source =
        "events {}\nhttp { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_hide_header X-A; "
        "proxy_read_timeout 1s; proxy_pass http://127.0.0.1:9000; } } }\n";
    const std::string explicit_path = directory + "/explicit.conf";
    const std::string omitted_path = directory + "/omitted.conf";
    REQUIRE(write_file(explicit_path, explicit_source));
    REQUIRE(write_file(omitted_path, omitted_source));
    const RunResult explicit_run =
        run_converter(g_executable, "nginx-http", explicit_path, explicit_path);
    const RunResult omitted_run =
        run_converter(g_executable, "nginx-http", omitted_path, omitted_path);
    REQUIRE(WIFEXITED(explicit_run.status));
    REQUIRE(WIFEXITED(omitted_run.status));
    CHECK_EQ(WEXITSTATUS(explicit_run.status), 0);
    CHECK_EQ(WEXITSTATUS(omitted_run.status), 0);
    CHECK(explicit_run.err.empty());
    CHECK(omitted_run.err.empty());
    CHECK_EQ(explicit_run.out, omitted_run.out);
    CHECK(explicit_run.out.find("hide_headers: [\"Date\", \"Server\", \"X-Pad\", \"X-A\"]") !=
          std::string::npos);

    const std::string off_source =
        "events {}\nhttp { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_buffering off; "
        "proxy_read_timeout 1s; proxy_pass http://127.0.0.1:9000; } } }\n";
    const std::string off_path = directory + "/off.conf";
    REQUIRE(write_file(off_path, off_source));
    const RunResult off_run = run_converter(g_executable, "nginx-http", off_path, off_path);
    REQUIRE(WIFEXITED(off_run.status));
    CHECK_EQ(WEXITSTATUS(off_run.status), 0);
    CHECK(off_run.err.empty());
    CHECK(off_run.out.find("response_read_timeout: 1s") != std::string::npos);
    CHECK(off_run.out.find("response_buffering:") == std::string::npos);
    const std::string off_reordered_source =
        "events {}\nhttp { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_pass "
        "http://127.0.0.1:9000; proxy_read_timeout 1s; proxy_buffering off; } } }\n";
    const std::string off_reordered_path = directory + "/off-reordered.conf";
    REQUIRE(write_file(off_reordered_path, off_reordered_source));
    const RunResult off_reordered_run =
        run_converter(g_executable, "nginx-http", off_reordered_path, off_reordered_path);
    REQUIRE(WIFEXITED(off_reordered_run.status));
    CHECK_EQ(WEXITSTATUS(off_reordered_run.status), 0);
    CHECK(off_reordered_run.err.empty());
    CHECK_EQ(off_reordered_run.out, off_run.out);

    const auto diagnostic_prefix = [](const std::string& filename,
                                      const std::string& input,
                                      const std::string& token,
                                      size_t occurrence = 0u) {
        size_t offset = std::string::npos;
        size_t search = 0u;
        for (::safecpp::range_int<0> index; index <= occurrence; ++index) {
            offset = input.find(token, search);
            if (offset == std::string::npos) return std::string{};
            search = rut::test::checked_test_sum<size_t>(offset, token.size());
        }
        const size_t newline = input.rfind('\n', offset);
        const size_t line_start =
            newline == std::string::npos ? 0u : rut::test::checked_test_sum<size_t>(newline, 1u);
        const auto line = rut::test::checked_test_sum<decltype(rut::Span::line)>(
            std::count(input.begin(),
                       input.begin() + rut::test::checked_test_integer<rut::i64>(offset),
                       '\n'),
            1u);
        const auto col = rut::test::checked_test_sum<decltype(rut::Span::col)>(
            rut::test::checked_test_difference<size_t>(offset, line_start), 1u);
        return filename + ":" + std::to_string(line) + ":" + std::to_string(col) + ": ";
    };
    const std::string negative_prefix =
        "events {}\nhttp { log_format compat \"$request_length\"; access_log " + access_path +
        " compat; server { listen 127.0.0.1:8080; location / { proxy_hide_header X-A; ";
    const std::vector<std::tuple<std::string, std::string, std::string, size_t, std::string>>
        negative_cases = {
            {"off",
             "proxy_buffering off; proxy_read_timeout 1s; proxy_pass "
             "http://127.0.0.1:9000; } } }\n",
             "proxy_buffering",
             0u,
             "proxy_buffering off source is outside the bounded profile"},
            {"duplicate",
             "proxy_buffering on; proxy_buffering on; proxy_read_timeout 1s; proxy_pass "
             "http://127.0.0.1:9000; } } }\n",
             "proxy_buffering",
             1u,
             "duplicate proxy_buffering"},
            {"literal",
             "proxy_buffering $buffering; proxy_read_timeout 1s; proxy_pass "
             "http://127.0.0.1:9000; } } }\n",
             "$buffering",
             0u,
             "only literal proxy_buffering on or off is recognized"},
            {"no-timeout",
             "proxy_buffering on; proxy_pass http://127.0.0.1:9000; } } }\n",
             "proxy_buffering",
             0u,
             "proxy_buffering on requires the bounded timeout proxy profile"}};
    for (const auto& negative_case : negative_cases) {
        const std::string& name = std::get<0>(negative_case);
        const std::string negative_source = negative_prefix + std::get<1>(negative_case);
        const std::string negative_path = directory + "/negative-" + name + ".conf";
        REQUIRE(write_file(negative_path, negative_source));
        const RunResult negative_run =
            run_converter(g_executable, "nginx-http", negative_path, negative_path);
        REQUIRE(WIFEXITED(negative_run.status));
        CHECK_EQ(WEXITSTATUS(negative_run.status), 1);
        CHECK(negative_run.out.empty());
        const std::string& token = std::get<2>(negative_case);
        const size_t occurrence = std::get<3>(negative_case);
        CHECK(negative_run.err.find(
                  diagnostic_prefix(negative_path, negative_source, token, occurrence)) == 0u);
        CHECK(negative_run.err.find(std::get<4>(negative_case)) != std::string::npos);
    }
}

TEST(nginx_convert, rejects_usage_missing_malformed_and_special_inputs_without_stdout) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string malformed_path = directory + "/malformed.conf";
    REQUIRE(write_file(malformed_path, "server { location / { proxy_pass; }"));
    const RunResult malformed =
        run_converter(g_executable, "server", malformed_path, malformed_path);
    REQUIRE(WIFEXITED(malformed.status));
    CHECK_EQ(WEXITSTATUS(malformed.status), 1);
    CHECK(malformed.out.empty());
    CHECK(malformed.err.find(malformed_path + ":") == 0u);

    const RunResult wrong_format =
        run_converter(g_executable, "guess", malformed_path, malformed_path);
    REQUIRE(WIFEXITED(wrong_format.status));
    CHECK_EQ(WEXITSTATUS(wrong_format.status), 2);
    CHECK(wrong_format.out.empty());
    CHECK(wrong_format.err.find("usage:") == 0u);

    const RunResult missing = run_converter(
        g_executable, "server", directory + "/missing.conf", directory + "/missing.conf");
    REQUIRE(WIFEXITED(missing.status));
    CHECK_EQ(WEXITSTATUS(missing.status), 1);
    CHECK(missing.out.empty());

    const std::string empty_path = directory + "/empty.conf";
    REQUIRE(write_file(empty_path, std::string{}));
    const RunResult empty = run_converter(g_executable, "server", empty_path, empty_path);
    REQUIRE(WIFEXITED(empty.status));
    CHECK_EQ(WEXITSTATUS(empty.status), 1);
    CHECK(empty.out.empty());

    const std::string wrapper_path = directory + "/wrapper.conf";
    REQUIRE(write_file(wrapper_path,
                       "events {}\nhttp { server { listen 127.0.0.1:8080; location / { "
                       "proxy_pass http://127.0.0.1:9000; } } }\n"));
    const RunResult wrapper = run_converter(g_executable, "server", wrapper_path, wrapper_path);
    REQUIRE(WIFEXITED(wrapper.status));
    CHECK_EQ(WEXITSTATUS(wrapper.status), 1);
    CHECK(wrapper.out.empty());

    const std::string unsupported_path = directory + "/unsupported.conf";
    REQUIRE(write_file(unsupported_path,
                       "server { listen 8080; location / { add_header X-Test yes; "
                       "proxy_pass http://127.0.0.1:9000; } }\n"));
    const RunResult unsupported =
        run_converter(g_executable, "server", unsupported_path, unsupported_path);
    REQUIRE(WIFEXITED(unsupported.status));
    CHECK_EQ(WEXITSTATUS(unsupported.status), 1);
    CHECK(unsupported.out.empty());

    const std::string wrong_grammar_path = directory + "/wrong-grammar.conf";
    REQUIRE(write_file(wrong_grammar_path,
                       "server { listen 127.0.0.1:8080; location / { proxy_pass "
                       "http://127.0.0.1:9000; } }\n"));
    const RunResult wrong_grammar =
        run_converter(g_executable, "http", wrong_grammar_path, wrong_grammar_path);
    REQUIRE(WIFEXITED(wrong_grammar.status));
    CHECK_EQ(WEXITSTATUS(wrong_grammar.status), 1);
    CHECK(wrong_grammar.out.empty());

    const RunResult wrong_argc = run_converter_wrong_argc(g_executable);
    REQUIRE(WIFEXITED(wrong_argc.status));
    CHECK_EQ(WEXITSTATUS(wrong_argc.status), 2);
    CHECK(wrong_argc.out.empty());
    CHECK(wrong_argc.err.find("usage:") == 0u);

    const std::string fifo_path = directory + "/input.fifo";
    REQUIRE_EQ(mkfifo(fifo_path.c_str(), 0600), 0);
    const RunResult fifo = run_converter(g_executable, "server", fifo_path, fifo_path);
    REQUIRE(WIFEXITED(fifo.status));
    CHECK_EQ(WEXITSTATUS(fifo.status), 1);
    CHECK(fifo.out.empty());
}

TEST(nginx_convert, rejects_oversized_input_before_conversion) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string path = directory + "/large.conf";
    std::string oversized(1024u * 1024u + 1u, '#');
    oversized.back() = '\n';
    REQUIRE(write_file(path, oversized));
    const RunResult result = run_converter(g_executable, "server", path, path);
    REQUIRE(WIFEXITED(result.status));
    CHECK_EQ(WEXITSTATUS(result.status), 1);
    CHECK(result.out.empty());
    CHECK(result.err.find("1 MiB") != std::string::npos);
}

TEST(nginx_convert, accepts_exact_one_mib_regular_input_with_valid_prefix) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string path = directory + "/boundary.conf";
    const std::string prefix =
        "server { listen 127.0.0.1:8080; location / { proxy_pass "
        "http://127.0.0.1:9000; } }\n";
    REQUIRE_LT(prefix.size(), 1024u * 1024u);
    std::string boundary = prefix;
    boundary.append(rut::test::checked_test_difference<size_t>(1024u * 1024u, boundary.size()),
                    ' ');
    REQUIRE_EQ(boundary.size(), 1024u * 1024u);
    REQUIRE(write_file(path, boundary));
    const RunResult result = run_converter(g_executable, "server", path, path);
    REQUIRE(WIFEXITED(result.status));
    CHECK_EQ(WEXITSTATUS(result.status), 0);
    CHECK(result.err.empty());
    CHECK_FALSE(result.out.empty());
}

TEST(nginx_convert, rejects_embedded_nul_after_valid_prefix) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string path = directory + "/nul.conf";
    std::string source =
        "server { listen 127.0.0.1:8080; location / { proxy_pass "
        "http://127.0.0.1:9000; } }\n";
    source.push_back('\0');
    source += "server { listen 127.0.0.1:1; }\n";
    REQUIRE(write_file(path, source));
    const RunResult result = run_converter(g_executable, "server", path, path);
    REQUIRE(WIFEXITED(result.status));
    CHECK_EQ(WEXITSTATUS(result.status), 1);
    CHECK(result.out.empty());
    CHECK(result.err.find(path + ":") == 0u);
}

TEST(nginx_convert, rejects_directory_and_reports_long_filename_without_overread) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const RunResult directory_result = run_converter(g_executable, "server", directory, directory);
    REQUIRE(WIFEXITED(directory_result.status));
    CHECK_EQ(WEXITSTATUS(directory_result.status), 1);
    CHECK(directory_result.out.empty());
    std::string nested = directory;
    while (nested.size() <= 300u) {
        nested += "/nested";
        REQUIRE_EQ(mkdir(nested.c_str(), 0700), 0);
    }
    const std::string long_path = nested + "/bad.conf";
    REQUIRE(write_file(long_path, "server {"));
    const RunResult long_result = run_converter(g_executable, "server", long_path, long_path);
    REQUIRE(WIFEXITED(long_result.status));
    CHECK_EQ(WEXITSTATUS(long_result.status), 1);
    CHECK(long_result.out.empty());
    CHECK(long_result.err.find(long_path + ":") == 0u);
}

TEST(nginx_convert, output_failures_are_reported_without_sigpipe_termination) {
    const std::string directory = make_temp_dir();
    REQUIRE_FALSE(directory.empty());
    const std::string path = directory + "/valid.conf";
    const std::string source =
        "server { listen 127.0.0.1:8080; location / { proxy_pass "
        "http://127.0.0.1:9000; } }\n";
    REQUIRE(write_file(path, source));
    const std::string full_path = directory + "/full.out";
    REQUIRE(write_file(full_path, ""));
    const RunResult full = run_converter_to_file(g_executable, "server", path, full_path, true);
    REQUIRE(WIFEXITED(full.status));
    CHECK_EQ(WEXITSTATUS(full.status), 1);
    CHECK(full.out.empty());
    CHECK(full.err.find("stdout:1:1: output write failed") == 0u);
    const RunResult broken = run_converter_to_broken_pipe(g_executable, "server", path);
    REQUIRE(WIFEXITED(broken.status));
    CHECK_EQ(WEXITSTATUS(broken.status), 1);
    CHECK(broken.err.find("stdout:1:1: output write failed") == 0u);
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    g_executable = argv[1];
    return rut::test::run_all(1, argv);
}
