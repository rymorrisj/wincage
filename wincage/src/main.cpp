#include <windows.h>
#include <sddl.h>
#include <string>
#include <vector>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>

#include "container.h"
#include "job.h"
#include "watchdog.h"
#include "event.h"

#include "json_parse.h"

static std::string hex32(DWORD v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << v;
    return oss.str();
}

static std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    // Not a validity check: with dwFlags 0, malformed UTF-8 becomes U+FFFD.
    if (n <= 0) {
        throw std::runtime_error(
            "MultiByteToWideChar (size query) failed (" + hex32(GetLastError()) + ")");
    }
    std::wstring w(n - 1, L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n) == 0) {
        throw std::runtime_error(
            "MultiByteToWideChar (convert) failed (" + hex32(GetLastError()) + ")");
    }
    return w;
}

// sandbox.py parses the output as JSON, so non-ASCII paths must stay valid UTF-8.
static std::string to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1,
                                nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<size_t>(n), '\0');   // room for the NUL
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1,
                        s.data(), n, nullptr, nullptr);
    s.resize(static_cast<size_t>(n) - 1);          // drop the NUL
    return s;
}

static std::string sid_to_string(PSID sid) {
    LPWSTR str = nullptr;
    if (!ConvertSidToStringSidW(sid, &str)) return "";
    std::wstring ws(str);
    LocalFree(str);
    return std::string(ws.begin(), ws.end());
}

static void emit_error(const std::string& stage,
                       const std::string& message) {
    std::cout << JsonOut()
        .set("stage",           std::string("error"))
        .set("error_stage",     stage)
        .set("error",           message)
        .set("sid",             std::string(""))
        .set("pid",             0LL)
        .set("event_name",      std::string(""))
        .dump() << "\n";
    std::cout.flush();
}

// A single WriteFile, because the target shares this pipe and could otherwise
// write between the token and the message and pass its text off as the host's.
static void log_host(const std::string& token, const std::string& message) {
    std::string line = "\n" + token + "sandbox_host: " + message + "\n";
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), line.data(),
              static_cast<DWORD>(line.size()), &written, nullptr);
}

static DWORD access_to_mask(const std::wstring& access) {
    // Unknown strings fall through to read-only; sandbox.py _validate rejects them first.
    if (access == L"rw") return 0x0012019F; // FILE_GENERIC_READ | FILE_GENERIC_WRITE
    if (access == L"rwx") return 0x001201BF; // FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE
    if (access == L"x")  return 0x000000A0; // FILE_TRAVERSE | FILE_READ_ATTRIBUTES
    // "r" alone can't enumerate a directory: FILE_GENERIC_READ carries
    // FILE_LIST_DIRECTORY but not FILE_TRAVERSE, which CreateFile also requires.
    if (access == L"rx") return 0x001200A9; // FILE_GENERIC_READ | FILE_TRAVERSE
    return 0x00120089;                      // FILE_GENERIC_READ
}

struct BrokerFile {
    std::wstring path;
    std::wstring access; // "r", "rw", "x", "rx", or "rwx"
    std::wstring mode;   // "secure", "inherit", or "grant"
};

struct LaunchConfig {
    std::wstring moniker;
    std::wstring exe_path;
    std::vector<std::wstring> args;
    std::wstring working_dir;
    std::vector<BrokerFile> broker_files;
    JobConfig job_config;
    DWORD parent_pid;
    bool breakaway;
    bool capture_target_stdout;
    std::string log_token;
};

static std::vector<BrokerFile> parse_broker_files(const JVal& j) {
    std::vector<BrokerFile> out;
    for (auto& f : j.at("broker_files").arr) {
        BrokerFile bf;
        bf.path   = to_wide(f.at("path").get<std::string>());
        bf.access = to_wide(f.at("access").get<std::string>());
        bf.mode   = to_wide(f.at("mode").get<std::string>());
        out.push_back(std::move(bf));
    }
    return out;
}

static LaunchConfig parse_config(const JVal& j) {
    LaunchConfig cfg;
    cfg.moniker     = to_wide(j.at("moniker").get<std::string>());
    cfg.exe_path    = to_wide(j.at("exe_path").get<std::string>());
    cfg.working_dir = to_wide(j.value("working_dir", std::string{}));
    cfg.parent_pid  = j.at("parent_pid").get<DWORD>();
    cfg.breakaway   = j.value("breakaway", false);
    cfg.capture_target_stdout = j.value("capture_target_stdout", false);
    cfg.log_token   = j.value("log_token", std::string{});

    for (auto& a : j.at("args").arr) {
        cfg.args.push_back(to_wide(a.get<std::string>()));
    }

    cfg.broker_files = parse_broker_files(j);

    auto& jc = j.at("job_config");
    cfg.job_config.cpu_max_rate        = jc.at("cpu_max_rate").get<DWORD>();
    cfg.job_config.cpu_min_rate        = jc.at("cpu_min_rate").get<DWORD>();
    // at() throws on absence rather than defaulting, so a payload that predates
    // this field fails loudly instead of silently applying an unwanted CPU cap.
    cfg.job_config.skip_cpu_limit      = jc.at("skip_cpu_limit").get<bool>();
    cfg.job_config.skip_memory_limit   = jc.at("skip_memory_limit").get<bool>();
    constexpr SIZE_T kBytesPerMb = 1024 * 1024;
    SIZE_T mb = jc.at("memory_limit_mb").get<SIZE_T>();
    if (mb > static_cast<SIZE_T>(-1) / kBytesPerMb)
        throw std::runtime_error("memory_limit_mb out of range");
    cfg.job_config.memory_limit_bytes  = mb * kBytesPerMb;

    return cfg;
}

// CommandLineToArgvW escaping, ported from CPython's subprocess.list2cmdline.
// Without it an argument can break out of its quotes and inject further arguments.
static std::wstring quote_arg(const std::wstring& arg) {
    std::wstring result;
    bool needquote = arg.empty()
                   || arg.find(L' ')  != std::wstring::npos
                   || arg.find(L'\t') != std::wstring::npos;
    if (needquote) result += L'"';

    size_t bs_count = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++bs_count;
        } else if (c == L'"') {
            result.append(bs_count * 2, L'\\');
            bs_count = 0;
            result += L"\\\"";
        } else {
            if (bs_count) {
                result.append(bs_count, L'\\');
                bs_count = 0;
            }
            result += c;
        }
    }

    // Backslashes before the closing quote are doubled so they cannot escape it.
    result.append(needquote ? bs_count * 2 : bs_count, L'\\');
    if (needquote) result += L'"';
    return result;
}

static std::wstring build_cmdline(const std::wstring& exe,
                                  const std::vector<std::wstring>& args) {
    std::wstring result = quote_arg(exe);
    for (auto& a : args) {
        result += L' ';
        result += quote_arg(a);
    }
    return result;
}

static std::vector<wchar_t> build_env_block(const std::vector<std::wstring>& extra_vars) {
    std::vector<wchar_t> block;
    wchar_t* parent = GetEnvironmentStringsW();
    if (parent) {
        for (wchar_t* p = parent; *p; ) {
            size_t len = wcslen(p) + 1;
            block.insert(block.end(), p, p + len);
            p += len;
        }
        FreeEnvironmentStringsW(parent);
    }
    for (auto& var : extra_vars) {
        block.insert(block.end(), var.begin(), var.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0'); // double-null terminator
    return block;
}

// Owns a PROC_THREAD_ATTRIBUTE_LIST for the lifetime of one CreateProcessW call.
//
// Callers MUST honour build()'s return value: get() still returns the partial
// list after a failure, and launching with it means the AppContainer SID is
// silently absent from the child's token while the host reports a sandboxed start.
//
// `sc` and `handles` are referenced by the attribute list itself and must
// stay alive and unmodified until CreateProcessW returns.
class ProcThreadAttrList {
public:
    ProcThreadAttrList() = default;
    ~ProcThreadAttrList() { reset(); }
    ProcThreadAttrList(const ProcThreadAttrList&) = delete;
    ProcThreadAttrList& operator=(const ProcThreadAttrList&) = delete;

    bool build(SECURITY_CAPABILITIES& sc,
               std::vector<HANDLE>& handles,
               std::string& err) {
        reset();

        constexpr DWORD count = 2;
        SIZE_T          size  = 0;
        // Fails by design with ERROR_INSUFFICIENT_BUFFER, reporting the size.
        InitializeProcThreadAttributeList(nullptr, count, 0, &size);
        buf_.assign(size, 0);

        auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buf_.data());
        if (!InitializeProcThreadAttributeList(list, count, 0, &size)) {
            err = "InitializeProcThreadAttributeList failed ("
                + hex32(GetLastError()) + ")";
            return false;
        }
        list_        = list;
        initialised_ = true;

        if (!UpdateProcThreadAttribute(
                list_, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                &sc, sizeof(sc), nullptr, nullptr)) {
            err = "UpdateProcThreadAttribute (SECURITY_CAPABILITIES) failed ("
                + hex32(GetLastError()) + ")";
            return false;
        }

        if (!UpdateProcThreadAttribute(
                list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.data(), handles.size() * sizeof(HANDLE),
                nullptr, nullptr)) {
            err = "UpdateProcThreadAttribute (HANDLE_LIST) failed ("
                + hex32(GetLastError()) + ")";
            return false;
        }
        return true;
    }

    LPPROC_THREAD_ATTRIBUTE_LIST get() const { return list_; }

private:
    void reset() {
        if (initialised_) {
            DeleteProcThreadAttributeList(list_);
            initialised_ = false;
        }
        list_ = nullptr;
    }

    std::vector<BYTE>            buf_;
    LPPROC_THREAD_ATTRIBUTE_LIST list_        = nullptr;
    bool                         initialised_ = false;
};

static int run_reset(const std::string& moniker_utf8) {
    std::wstring moniker = to_wide(moniker_utf8);
    HRESULT hr = AppContainer::reset(moniker);
    if (FAILED(hr)) {
        std::cerr << "DeleteAppContainerProfile failed: 0x"
                  << std::hex << hr << "\n";
        return 1;
    }
    return 0;
}

// Aborts on the first failure so the caller never mistakes a partial revoke for success.
static int run_revoke(const std::wstring& moniker,
                      const std::vector<BrokerFile>& broker_files) {
    AppContainer container(moniker);
    HRESULT hr = container.derive_sid();
    if (FAILED(hr)) {
        emit_error("CONTAINER_PROVISION",
                   "DeriveAppContainerSidFromAppContainerName failed ("
                       + hex32(static_cast<DWORD>(hr)) + ")");
        return 1;
    }

    // REVOKE_ACCESS succeeds even when no ACE matches, so a mistyped moniker is
    // only visible through these counts.
    int checked_count = 0;
    int revoked_count = 0;

    for (const BrokerFile& bf : broker_files) {
        // "inherit" never touched the DACL.
        if (bf.mode == L"inherit") continue;
        checked_count++;

        HRESULT entry_hr;
        bool had_ace = false;
        const char* what;
        if (bf.mode == L"grant") {
            entry_hr = container.revoke_directory(bf.path, had_ace);
            what = "revoke_directory";
        } else if (bf.mode == L"secure") {
            entry_hr = container.revoke_existing_file(bf.path, had_ace);
            what = "revoke_existing_file";
        } else {
            emit_error("DACL_REVOKE", "unrecognised broker_file mode '"
                                          + to_utf8(bf.mode) + "' for '"
                                          + to_utf8(bf.path) + "'");
            return 1;
        }

        if (FAILED(entry_hr)) {
            emit_error("DACL_REVOKE",
                       std::string(what) + " failed for '" + to_utf8(bf.path)
                           + "' (" + hex32(static_cast<DWORD>(entry_hr)) + ")");
            return 1;
        }
        if (had_ace) revoked_count++;
    }

    std::cout << JsonOut()
        .set("stage",          std::string("revoked"))
        .set("checked_count",  static_cast<long long>(checked_count))
        .set("revoked_count",  static_cast<long long>(revoked_count))
        .dump() << "\n";
    std::cout.flush();
    return 0;
}

static int run_launch(const LaunchConfig& cfg) {
    AppContainer container(cfg.moniker);
    auto cr = container.provision();
    if (cr == ContainerResult::Failed) {
        emit_error("CONTAINER_PROVISION",
                   "CreateAppContainerProfile failed ("
                       + hex32(static_cast<DWORD>(container.last_provision_error())) + ")");
        return 1;
    }

    HRESULT hr_grant_winstation = container.grant_window_station();
    if (FAILED(hr_grant_winstation)) {
        emit_error("CONTAINER_PROVISION",
                   "grant_window_station failed ("
                       + hex32(static_cast<DWORD>(hr_grant_winstation)) + ")");
        return 1;
    }

    // Any failed entry aborts the launch: a skipped grant would only surface later
    // as an opaque failure inside the target.
    std::vector<HANDLE>       inherit_handles;
    std::vector<std::wstring> sandbox_env_vars;

    auto close_inherit_handles = [&inherit_handles]() {
        for (HANDLE h : inherit_handles) CloseHandle(h);
        inherit_handles.clear();
    };

    auto fail_dacl = [&](const std::string& what,
                         const std::wstring& path,
                         const std::string& code) -> int {
        close_inherit_handles();
        emit_error("DACL_GRANT",
                   what + " failed for '" + to_utf8(path) + "' (" + code + ")");
        return 1;
    };

    for (size_t i = 0; i < cfg.broker_files.size(); i++) {
        const BrokerFile& bf   = cfg.broker_files[i];
        DWORD             mask = access_to_mask(bf.access);

        if (bf.mode == L"secure") {
            HRESULT hr = container.secure_existing_file(bf.path, mask);
            if (FAILED(hr))
                return fail_dacl("secure_existing_file", bf.path,
                                 hex32(static_cast<DWORD>(hr)));

        } else if (bf.mode == L"inherit") {
            SECURITY_ATTRIBUTES sa = {};
            sa.nLength        = sizeof(sa);
            sa.bInheritHandle = TRUE;
            HANDLE h = CreateFileW(
                bf.path.c_str(), mask,
                FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
            );
            if (h == INVALID_HANDLE_VALUE)
                return fail_dacl("CreateFileW (inherit)", bf.path,
                                 hex32(GetLastError()));
            std::wostringstream oss;
            oss << L"SANDBOX_HANDLE_" << i << L"="
                << static_cast<unsigned long long>(
                       reinterpret_cast<uintptr_t>(h));
            sandbox_env_vars.push_back(oss.str());
            inherit_handles.push_back(h);

        } else if (bf.mode == L"grant") {
            HRESULT hr = container.grant_directory(bf.path, mask);
            if (FAILED(hr))
                return fail_dacl("grant_directory", bf.path,
                                 hex32(static_cast<DWORD>(hr)));

        } else {
            // Only reachable if sandbox_config.py and this file disagree on modes.
            return fail_dacl("unrecognised broker_file mode '"
                                 + to_utf8(bf.mode) + "'",
                             bf.path, "CONFIG");
        }
    }

    // The target must never hold the host's own stdout, which carries the JSON protocol.
    HANDLE target_stdin       = nullptr;
    HANDLE target_stdout      = nullptr;
    HANDLE target_stderr      = nullptr;
    HANDLE target_stdout_read = nullptr;

    auto close_target_stdout_read = [&target_stdout_read]() {
        if (target_stdout_read) {
            CloseHandle(target_stdout_read);
            target_stdout_read = nullptr;
        }
    };

    auto fail_stdio = [&](const char* what) -> int {
        DWORD error = GetLastError();
        close_target_stdout_read();
        close_inherit_handles();
        emit_error("PROCESS_CREATE",
                   std::string(what) + " failed (" + hex32(error) + ")");
        return 1;
    };

    SECURITY_ATTRIBUTES stdio_sa = { sizeof(stdio_sa), nullptr, TRUE };

    auto open_nul = [&](HANDLE& out, DWORD access) -> bool {
        out = CreateFileW(L"NUL", access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          &stdio_sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (out == INVALID_HANDLE_VALUE) return false;
        inherit_handles.push_back(out);
        return true;
    };

    if (!open_nul(target_stdin, GENERIC_READ))
        return fail_stdio("CreateFileW (NUL for target stdin)");

    if (cfg.capture_target_stdout) {
        if (!CreatePipe(&target_stdout_read, &target_stdout, &stdio_sa, 0))
            return fail_stdio("CreatePipe (target stdout)");
        inherit_handles.push_back(target_stdout);
        if (!SetHandleInformation(target_stdout_read, HANDLE_FLAG_INHERIT, 0))
            return fail_stdio("SetHandleInformation (target stdout)");
        target_stderr = target_stdout;
    } else {
        if (!open_nul(target_stdout, GENERIC_WRITE))
            return fail_stdio("CreateFileW (NUL for target stdout)");
        // The type check matters: a missing stderr can be INVALID_HANDLE_VALUE, which
        // DuplicateHandle would turn into a handle to the host process for the target.
        HANDLE host_stderr = GetStdHandle(STD_ERROR_HANDLE);
        if (GetFileType(host_stderr) != FILE_TYPE_UNKNOWN
            && DuplicateHandle(GetCurrentProcess(), host_stderr,
                               GetCurrentProcess(), &target_stderr,
                               0, TRUE, DUPLICATE_SAME_ACCESS)) {
            inherit_handles.push_back(target_stderr);
        } else if (!open_nul(target_stderr, GENERIC_WRITE)) {
            return fail_stdio("CreateFileW (NUL for target stderr)");
        }
    }

    SandboxEvent evt(cfg.moniker, cfg.parent_pid);
    if (evt.create() == EventResult::Failed) {
        close_target_stdout_read();
        close_inherit_handles();
        emit_error("PROCESS_CREATE",
                   "CreateEventW failed (" + hex32(evt.last_create_error()) + ")");
        return 1;
    }

    SECURITY_CAPABILITIES sc = {};
    sc.AppContainerSid = container.sid();

    std::vector<wchar_t> env_block;
    bool use_custom_env = !sandbox_env_vars.empty();
    if (use_custom_env) {
        env_block = build_env_block(sandbox_env_vars);
    }
    LPVOID  env_ptr     = use_custom_env
                          ? static_cast<LPVOID>(env_block.data())
                          : nullptr;
    LPCWSTR working_dir = cfg.working_dir.empty() ? nullptr
                                                  : cfg.working_dir.c_str();

    auto create_sandboxed = [&](bool breakaway,
                                PROCESS_INFORMATION& out_pi,
                                std::string& err) -> bool {
        ProcThreadAttrList attrs;
        if (!attrs.build(sc, inherit_handles, err)) return false;

        STARTUPINFOEXW si = {};
        si.StartupInfo.cb          = sizeof(si);
        si.StartupInfo.dwFlags     = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
        si.StartupInfo.wShowWindow = SW_SHOWNORMAL;
        si.StartupInfo.hStdInput   = target_stdin;
        si.StartupInfo.hStdOutput  = target_stdout;
        si.StartupInfo.hStdError   = target_stderr;
        si.lpAttributeList         = attrs.get();

        DWORD create_flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
        if (use_custom_env) create_flags |= CREATE_UNICODE_ENVIRONMENT;
        if (breakaway)      create_flags |= CREATE_BREAKAWAY_FROM_JOB;

        std::wstring cmdline = build_cmdline(cfg.exe_path, cfg.args);
        out_pi = PROCESS_INFORMATION{};

        if (!CreateProcessW(
                cfg.exe_path.c_str(),
                cmdline.data(),
                nullptr, nullptr,
                TRUE,
                create_flags,
                env_ptr,
                working_dir,
                &si.StartupInfo,
                &out_pi)) {
            err = std::string("CreateProcessW")
                + (breakaway ? " (breakaway)" : "")
                + " failed (" + hex32(GetLastError()) + ")";
            return false;
        }
        return true;
    };

    PROCESS_INFORMATION pi = {};
    std::string         create_err;

    if (!create_sandboxed(cfg.breakaway, pi, create_err)) {
        close_target_stdout_read();
        close_inherit_handles();
        emit_error("PROCESS_CREATE", create_err);
        return 1;
    }

    auto kill_process = [&pi]() {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        pi = PROCESS_INFORMATION{};
    };

    // Limits are applied before assignment so the process can never run outside
    // its caps once resumed.
    JobObject job;
    HRESULT hr_job_create = job.create();
    if (FAILED(hr_job_create)) {
        kill_process();
        close_target_stdout_read();
        close_inherit_handles();
        emit_error("JOB_ASSIGN",
                   "JobObject::create failed (" + hex32(static_cast<DWORD>(hr_job_create)) + ")");
        return 1;
    }

    HRESULT hr_apply_limits = job.apply_limits(cfg.job_config);
    if (FAILED(hr_apply_limits)) {
        kill_process();
        close_target_stdout_read();
        close_inherit_handles();
        emit_error("JOB_ASSIGN",
                   "JobObject::apply_limits failed ("
                       + hex32(static_cast<DWORD>(hr_apply_limits)) + ")");
        return 1;
    }

    // ERROR_ACCESS_DENIED from AssignProcessToJobObject signals a job forbidding
    // a second assignment, the one condition the breakaway relaunch clears.
    //
    // Do not widen this to IsProcessInJob(h, nullptr, ...): that's true for
    // essentially every process on Windows 11, so the retry would fire
    // unconditionally and every launch would recreate the child needlessly.
    //
    // cfg.breakaway is re-checked because a retry would use identical flags and
    // cannot help; aborting beats launching the same process twice.
    HRESULT hr_assign = job.assign(pi.hProcess);
    if (hr_assign == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) && !cfg.breakaway) {
        kill_process();
        if (!create_sandboxed(true, pi, create_err)) {
            close_target_stdout_read();
            close_inherit_handles();
            emit_error("PROCESS_CREATE", create_err);
            return 1;
        }
        hr_assign = job.assign(pi.hProcess);
    }
    if (FAILED(hr_assign)) {
        kill_process();
        close_target_stdout_read();
        close_inherit_handles();
        emit_error("JOB_ASSIGN",
                   "JobObject::assign failed ("
                       + hex32(static_cast<DWORD>(hr_assign)) + ")");
        return 1;
    }

    // Close our inheritable copies. The child holds inherited duplicates.
    close_inherit_handles();

    // A duplicated handle rather than a pid, which could be reused before Python
    // opens it. Access covers only terminate, poll/wait and job assignment.
    HANDLE parent_for_dup = OpenProcess(PROCESS_DUP_HANDLE, FALSE, cfg.parent_pid);
    if (!parent_for_dup) {
        std::string err = "OpenProcess(parent, PROCESS_DUP_HANDLE) failed ("
            + hex32(GetLastError()) + ")";
        kill_process();
        close_target_stdout_read();
        emit_error("PROCESS_CREATE", err);
        return 1;
    }

    HANDLE dup_target_handle = nullptr;
    BOOL dup_ok = DuplicateHandle(
        GetCurrentProcess(), pi.hProcess,
        parent_for_dup, &dup_target_handle,
        PROCESS_TERMINATE | PROCESS_SET_QUOTA
            | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        FALSE, 0);
    DWORD dup_error = GetLastError();
    CloseHandle(parent_for_dup);
    if (!dup_ok) {
        std::string err = "DuplicateHandle to parent failed (" + hex32(dup_error) + ")";
        kill_process();
        close_target_stdout_read();
        emit_error("PROCESS_CREATE", err);
        return 1;
    }

    std::string evt_name = to_utf8(evt.name());

    // Sent while the target is still suspended, so nothing it does can precede it.
    std::cout << JsonOut()
        .set("sid",            sid_to_string(container.sid()))
        .set("pid",            static_cast<long long>(pi.dwProcessId))
        .set("process_handle", static_cast<long long>(reinterpret_cast<INT_PTR>(dup_target_handle)))
        .set("event_name",     evt_name)
        .set("stage",          std::string("started"))
        .dump() << "\n";
    std::cout.flush();

    DWORD resume_result = ResumeThread(pi.hThread);
    DWORD resume_error  = GetLastError();
    CloseHandle(pi.hThread);
    if (resume_result == static_cast<DWORD>(-1)) {
        job.terminate(1);
        CloseHandle(pi.hProcess);
        close_target_stdout_read();
        emit_error("PROCESS_CREATE",
                   "ResumeThread failed (" + hex32(resume_error) + ")");
        evt.signal();
        return 1;
    }

    // "started" is already reported, so a watchdog setup failure cannot abort the
    // launch; it only loses parent-death teardown.
    HANDLE parent_handle = OpenProcess(SYNCHRONIZE, FALSE, cfg.parent_pid);
    DWORD  parent_error  = GetLastError();
    HANDLE done_event    = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    DWORD  done_error    = GetLastError();
    bool watchdog_usable = (parent_handle != nullptr) && (done_event != nullptr);
    if (!parent_handle) {
        log_host(cfg.log_token,
                 "OpenProcess(parent_pid=" + std::to_string(cfg.parent_pid)
                     + ") failed (" + hex32(parent_error)
                     + "); parent-death detection disabled for this launch.");
    }
    if (!done_event) {
        log_host(cfg.log_token,
                 "CreateEventW(done_event) failed (" + hex32(done_error)
                     + "); parent-death detection disabled for this launch.");
    }

    Watchdog watchdog(parent_handle, done_event);
    if (watchdog_usable) watchdog.start();

    // Must start before the wait below: with no reader, a target that fills the
    // pipe blocks forever and never exits.
    std::string target_output_buf;
    std::thread target_output_thread;
    if (cfg.capture_target_stdout) {
        target_output_thread = std::thread([&target_output_buf, target_stdout_read]() {
            char  chunk[4096];
            DWORD n = 0;
            while (ReadFile(target_stdout_read, chunk, sizeof(chunk), &n, nullptr) && n > 0) {
                target_output_buf.append(chunk, n);
            }
        });
    }

    DWORD wait_result;
    if (watchdog_usable) {
        HANDLE wait_handles[2] = { pi.hProcess, done_event };
        wait_result = WaitForMultipleObjects(2, wait_handles, FALSE, INFINITE);
    } else {
        wait_result = WaitForSingleObject(pi.hProcess, INFINITE);
    }
    DWORD wait_error = GetLastError();

    watchdog.stop();

    if (watchdog_usable && wait_result == WAIT_FAILED) {
        log_host(cfg.log_token,
                 "WaitForMultipleObjects failed (" + hex32(wait_error)
                     + "); falling back to a direct wait on the child process.");
        wait_result = WaitForSingleObject(pi.hProcess, INFINITE);
        wait_error  = GetLastError();
    }

    const bool target_exited = wait_result == WAIT_OBJECT_0;
    const bool parent_died =
        watchdog_usable && wait_result == static_cast<DWORD>(WAIT_OBJECT_0 + 1);

    DWORD exit_code = 0;
    BOOL  got_exit_code    = GetExitCodeProcess(pi.hProcess, &exit_code);
    DWORD exit_code_error  = got_exit_code ? 0 : GetLastError();
    // STILL_ACTIVE (259) is also a legal exit code, so the wait result decides.
    const bool child_still_running =
        !target_exited && got_exit_code && exit_code == STILL_ACTIVE;
    CloseHandle(pi.hProcess);

    // A live target holds the capture pipe open, so the join below would never
    // return and the job would never close to kill it.
    if (!target_exited) job.terminate(1);

    if (done_event) CloseHandle(done_event);

    if (cfg.capture_target_stdout) {
        target_output_thread.join();
        close_target_stdout_read();
    }

    if (!got_exit_code) {
        emit_error("PROCESS_CREATE",
                   "GetExitCodeProcess failed (" + hex32(exit_code_error) + ")");
        evt.signal();
        return 1;
    }

    if (child_still_running) {
        if (parent_died) {
            std::cout << JsonOut().set("stage", std::string("parent_died")).dump() << "\n";
            std::cout.flush();
        } else {
            emit_error("WATCHDOG", "wait on target failed (" + hex32(wait_error) + ")");
        }
        evt.signal();
        return 1;
    }

    JsonOut exited_json;
    exited_json.set("stage",     std::string("exited"))
               .set("exit_code", static_cast<long long>(exit_code));
    if (cfg.capture_target_stdout) {
        exited_json.set("target_output", target_output_buf);
    }
    std::cout << exited_json.dump() << "\n";
    std::cout.flush();

    // Unblocks the Python named-event watcher.
    evt.signal();

    return static_cast<int>(exit_code);
}

int main(int argc, char* argv[]) {
    if (argc == 3 && std::string(argv[1]) == "--reset") {
        // This mode reports through stderr, not the JSON protocol.
        try {
            return run_reset(argv[2]);
        } catch (const std::exception& ex) {
            std::cerr << "sandbox_host --reset: " << ex.what() << "\n";
            return 1;
        }
    }

    if (argc == 3 && std::string(argv[1]) == "--revoke") {
        std::string moniker_utf8 = argv[2];
        std::string input;
        {
            std::ostringstream oss;
            oss << std::cin.rdbuf();
            input = oss.str();
        }
        if (input.empty()) {
            emit_error("CONFIG_VALIDATION", "No JSON payload received on stdin for --revoke");
            return 1;
        }
        try {
            JVal j = json_parse(input);
            return run_revoke(to_wide(moniker_utf8), parse_broker_files(j));
        } catch (const std::exception& ex) {
            emit_error("CONFIG_VALIDATION",
                       std::string("JSON parse error: ") + ex.what());
            return 1;
        }
    }

    if (argc != 1) {
        std::cerr << "usage: sandbox_host                    launch, JSON config on stdin\n"
                     "       sandbox_host --reset <moniker>  delete the AppContainer profile\n"
                     "       sandbox_host --revoke <moniker> revoke grants, JSON broker_files on stdin\n";
        return 2;
    }

    std::string input;
    {
        std::ostringstream oss;
        oss << std::cin.rdbuf();
        input = oss.str();
    }

    if (input.empty()) {
        emit_error("CONFIG_VALIDATION", "No JSON config received on stdin");
        return 1;
    }

    try {
        JVal j = json_parse(input);
        LaunchConfig cfg = parse_config(j);
        return run_launch(cfg);
    } catch (const std::exception& ex) {
        emit_error("CONFIG_VALIDATION",
                   std::string("JSON parse error: ") + ex.what());
        return 1;
    }
}
