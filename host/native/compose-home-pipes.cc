// Windows x64, Node-API. Load only in the independently pinned HOME host.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <rpc.h>
#include <process.h>
#define NAPI_VERSION 8
#include <node_api.h>

#include <cmath>
#include <cstdint>
#include <cwchar>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace {
constexpr DWORD kReadLimit = 8192;
constexpr DWORD kWriteLimit = 65536;
constexpr ULONGLONG kUnixEpoch = 116444736000000000ULL;

struct Handle {
  HANDLE value = nullptr;
  Handle() = default;
  explicit Handle(HANDLE h) : value(h == INVALID_HANDLE_VALUE ? nullptr : h) {}
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  Handle(Handle&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
  Handle& operator=(Handle&& other) noexcept {
    if (this != &other) {
      reset();
      value = std::exchange(other.value, nullptr);
    }
    return *this;
  }
  ~Handle() { reset(); }
  void reset() { if (value) CloseHandle(std::exchange(value, nullptr)); }
  explicit operator bool() const { return value != nullptr; }
};

Handle duplicate(HANDLE source, DWORD access, DWORD options = 0) {
  HANDLE copy = nullptr;
  if (!source || !DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
      &copy, access, FALSE, options)) return {};
  return Handle(copy);
}

ULONGLONG filetime(const FILETIME& time) {
  return (static_cast<ULONGLONG>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

ULONGLONG utc_ms() {
  FILETIME time{};
  GetSystemTimePreciseAsFileTime(&time);
  const ULONGLONG ticks = filetime(time);
  return ticks >= kUnixEpoch ? (ticks - kUnixEpoch) / 10000 : 0;
}

bool unsignalled(HANDLE event) {
  return event && WaitForSingleObject(event, 0) == WAIT_TIMEOUT;
}

struct Deadline {
  ULONGLONG utc;
  ULONGLONG ticks;
};

Deadline bounded(ULONGLONG utc) {
  const auto now = utc_ms();
  const auto elapsed = GetTickCount64();
  return {utc, utc > now && now > 0 ? elapsed + (utc - now) : elapsed};
}

DWORD remaining(Deadline limit) {
  const auto utc = utc_ms();
  const auto ticks = GetTickCount64();
  if (utc == 0 || utc >= limit.utc || ticks >= limit.ticks) return 0;
  const auto wall = limit.utc - utc;
  const auto monotonic = limit.ticks - ticks;
  const auto left = wall < monotonic ? wall : monotonic;
  return static_cast<DWORD>(left < MAXDWORD - 1 ? left : MAXDWORD - 1);
}

napi_value null_value(napi_env env) {
  napi_value value;
  return napi_get_null(env, &value) == napi_ok ? value : nullptr;
}

bool arguments(napi_env env, napi_callback_info info, size_t count, napi_value* values) {
  size_t available = count + 1;
  return napi_get_cb_info(env, info, &available, values, nullptr, nullptr) == napi_ok &&
    available == count;
}

bool string_value(napi_env env, napi_value value, std::wstring& result) {
  size_t length = 0;
  if (napi_get_value_string_utf16(env, value, nullptr, 0, &length) != napi_ok ||
      length == 0 || length > 1024) return false;
  std::vector<char16_t> contents(length + 1);
  size_t copied = 0;
  if (napi_get_value_string_utf16(env, value, contents.data(), contents.size(), &copied) != napi_ok ||
      copied != length) return false;
  result.assign(contents.begin(), contents.begin() + copied);
  return result.find_first_of(L"\r\n\"") == std::wstring::npos &&
    result.find(L'\0') == std::wstring::npos;
}

bool number(napi_env env, napi_value value, ULONGLONG& out) {
  double n = 0;
  if (napi_get_value_double(env, value, &n) != napi_ok ||
      !std::isfinite(n) || n < 1 || n > 9007199254740991.0 || std::floor(n) != n) return false;
  out = static_cast<ULONGLONG>(n);
  return true;
}

void narrow(Deadline& limit, ULONGLONG expiry) {
  const auto sampled = bounded(expiry);
  if (sampled.utc < limit.utc) limit.utc = sampled.utc;
  if (sampled.ticks < limit.ticks) limit.ticks = sampled.ticks;
}

bool gate(napi_env env, napi_value callback, napi_value session, Deadline& limit) {
  napi_value receiver, result;
  ULONGLONG expires = 0;
  if (napi_get_undefined(env, &receiver) != napi_ok ||
      napi_call_function(env, receiver, callback, 1, &session, &result) != napi_ok ||
      !number(env, result, expires)) return false;
  narrow(limit, expires);
  return remaining(limit) > 0;
}

// Establish an owner-only DACL on the server side and retain the connected
// client created in this process. No caller-supplied pipe name is accepted.
struct Security {
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  ~Security() { if (descriptor) LocalFree(descriptor); }
};

bool private_security(Security& security) {
  HANDLE raw = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
  Handle token(raw);
  DWORD length = 0;
  GetTokenInformation(token.value, TokenUser, nullptr, 0, &length);
  if (!length || length > 65536) return false;
  std::vector<unsigned char> data(length);
  if (!GetTokenInformation(token.value, TokenUser, data.data(), length, &length)) return false;
  LPWSTR sid = nullptr;
  if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid, &sid)) return false;
  const std::wstring acl = std::wstring(L"D:P(A;;GA;;;") + sid + L")";
  LocalFree(sid);
  return ConvertStringSecurityDescriptorToSecurityDescriptorW(
    acl.c_str(), SDDL_REVISION_1, &security.descriptor, nullptr) != FALSE;
}

bool connected(HANDLE server);

bool make_pipe(bool hostWrites, const Security& security, Handle& server, Handle& client) {
  UUID id{};
  const auto status = UuidCreate(&id);
  if (status != RPC_S_OK && status != RPC_S_UUID_LOCAL_ONLY) return false;
  RPC_WSTR raw = nullptr;
  if (UuidToStringW(&id, &raw) != RPC_S_OK) return false;
  const std::wstring name = std::wstring(L"\\\\.\\pipe\\fleet-home-") + reinterpret_cast<wchar_t*>(raw);
  RpcStringFreeW(&raw);
  SECURITY_ATTRIBUTES owner{sizeof(owner), security.descriptor, FALSE};
  server = Handle(CreateNamedPipeW(name.c_str(),
    (hostWrites ? PIPE_ACCESS_OUTBOUND : PIPE_ACCESS_INBOUND) | FILE_FLAG_OVERLAPPED |
      FILE_FLAG_FIRST_PIPE_INSTANCE,
    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
    1, 65536, 65536, 0, &owner));
  if (!server) return false;
  client = Handle(CreateFileW(name.c_str(), hostWrites ? GENERIC_READ : GENERIC_WRITE,
    0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
  ULONG clientPid = 0, serverPid = 0;
  // CreateFile has already connected the two endpoints. Check each peer
  // immediately while holding both original handles.
  return client && connected(server.value) && GetNamedPipeClientProcessId(server.value, &clientPid) &&
    GetNamedPipeServerProcessId(client.value, &serverPid) &&
    clientPid == GetCurrentProcessId() && serverPid == clientPid;
}

std::wstring quoted(const std::wstring& value) {
  std::wstring result = L"\"";
  size_t slashes = 0;
  for (const auto ch : value) {
    if (ch == L'\\') { slashes++; continue; }
    result.append(ch == L'"' ? 2 * slashes + 1 : slashes, L'\\');
    slashes = 0;
    result.push_back(ch);
  }
  result.append(2 * slashes, L'\\');
  result.push_back(L'"');
  return result;
}

bool absolute_dos(const std::wstring& path) {
  return path.size() > 3 && path[0] >= L'A' && path[0] <= L'Z' &&
    path[1] == L':' && path[2] == L'\\' && path.find(L':', 2) == std::wstring::npos;
}

bool lower_hex(const std::wstring& s) {
  if (s.size() != 64) return false;
  bool nonzero = false;
  for (auto c : s) {
    if (!(c >= L'0' && c <= L'9') && !(c >= L'a' && c <= L'f')) return false;
    nonzero = nonzero || c != L'0';
  }
  return nonzero;
}

struct Attributes {
  std::vector<unsigned char> bytes;
  LPPROC_THREAD_ATTRIBUTE_LIST value = nullptr;
  ~Attributes() { if (value) DeleteProcThreadAttributeList(value); }
  bool initialize() {
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    if (!size) return false;
    bytes.resize(size);
    auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
    if (!InitializeProcThreadAttributeList(list, 1, 0, &size)) return false;
    value = list;
    return true;
  }
  bool set(HANDLE (&handles)[3]) {
    return UpdateProcThreadAttribute(value, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
      handles, sizeof(handles), nullptr, nullptr) != FALSE;
  }
};

enum class ClientState { unknown, running, exited };

struct Session {
  Handle input, output, cancelled, withdrawal, changed, process, watchdog;
  std::mutex mutex;
  Deadline limit{};
  bool reading = false, writing = false;
  bool closed = false, terminationPending = false;

  bool live_locked() const {
    return !closed && remaining(limit) > 0 &&
      unsignalled(cancelled.value) && unsignalled(withdrawal.value);
  }
  bool live() {
    std::lock_guard lock(mutex);
    return live_locked();
  }
  ClientState client_locked(DWORD& exitCode) const {
    if (!process) return ClientState::unknown;
    const auto state = WaitForSingleObject(process.value, 0);
    if (state == WAIT_TIMEOUT) return ClientState::running;
    if (state == WAIT_OBJECT_0 && GetExitCodeProcess(process.value, &exitCode)) return ClientState::exited;
    return ClientState::unknown;
  }
  bool permits_io_locked(bool writing) const {
    DWORD exitCode = 0;
    const auto state = client_locked(exitCode);
    return live_locked() && (state == ClientState::running ||
      (!writing && state == ClientState::exited && exitCode == 0));
  }
  bool permits_io(bool writing) {
    std::lock_guard lock(mutex);
    return permits_io_locked(writing);
  }
  bool tighten_locked(Deadline bound) {
    if (bound.utc < limit.utc || bound.ticks < limit.ticks) {
      if (bound.utc < limit.utc) limit.utc = bound.utc;
      if (bound.ticks < limit.ticks) limit.ticks = bound.ticks;
      if (!SetEvent(changed.value)) {
        close_locked(true);
        return false;
      }
    }
    if (live_locked()) return true;
    close_locked(true);
    return false;
  }
  bool authorize(napi_env env, napi_value callback, napi_value session) {
    Deadline bound;
    {
      std::lock_guard lock(mutex);
      if (!live_locked()) return false;
      bound = limit;
    }
    if (!gate(env, callback, session, bound)) return false;
    std::lock_guard lock(mutex);
    return tighten_locked(bound);
  }
  void close_locked(bool abortClient) {
    if (!closed) {
      closed = true;
      if (cancelled) SetEvent(cancelled.value);
      input.reset();
      output.reset();
    }
    if (!abortClient || !process || terminationPending) return;
    if (WaitForSingleObject(process.value, 0) == WAIT_OBJECT_0) return;
    // The request is one-use and asynchronous. Only a separate wait can
    // confirm that the original attach client has terminated.
    terminationPending = true;
    TerminateProcess(process.value, 1);
  }
  const char* disposition_locked() const {
    if (!process) return "closed";
    return WaitForSingleObject(process.value, 0) == WAIT_OBJECT_0 ? "exited" : "unresolved";
  }
  const char* close(bool abortClient) {
    std::lock_guard lock(mutex);
    close_locked(abortClient);
    return disposition_locked();
  }
  ~Session() {
    close(true);
    if (watchdog) WaitForSingleObject(watchdog.value, INFINITE);
  }
};

unsigned __stdcall watch_session(void* raw) {
  auto& session = *static_cast<Session*>(raw);
  const HANDLE events[] = {session.withdrawal.value, session.cancelled.value, session.changed.value};
  for (;;) {
    DWORD left;
    {
      std::lock_guard lock(session.mutex);
      if (session.closed) return 0;
      left = remaining(session.limit);
      if (!left || !session.live_locked()) {
        session.close_locked(true);
        return 0;
      }
    }
    const auto wake = WaitForMultipleObjects(3, events, FALSE, left < 25 ? left : 25);
    if (wake != WAIT_TIMEOUT && wake != WAIT_OBJECT_0 + 2) {
      session.close(true);
      return 0;
    }
  }
}

struct InheritanceLock {
  HANDLE owned = nullptr;
  ~InheritanceLock() { if (owned) ReleaseMutex(owned); }

  bool acquire(HANDLE mutex, Session& session) {
    const HANDLE handles[] = {session.withdrawal.value, session.cancelled.value, mutex};
    const auto result = WaitForMultipleObjects(3, handles, FALSE, INFINITE);
    if (result == WAIT_ABANDONED_0 + 2) {
      // The old holder may have left inheritable handles behind.
      owned = mutex;
      return false;
    }
    if (result != WAIT_OBJECT_0 + 2) return false;
    owned = mutex;
    return session.live();
  }
};

Handle inherit_copy(HANDLE original) {
  HANDLE copy = nullptr;
  if (!DuplicateHandle(GetCurrentProcess(), original, GetCurrentProcess(), &copy, 0,
      TRUE, DUPLICATE_SAME_ACCESS)) return {};
  return Handle(copy);
}

constexpr napi_type_tag kSessionTag{0x41b624b7ce184960ULL, 0xb14309fe1a2fb9adULL};

Session* session_value(napi_env env, napi_value value) {
  void* raw = nullptr;
  bool matches = false;
  if (napi_check_object_type_tag(env, value, &kSessionTag, &matches) != napi_ok || !matches ||
      napi_get_value_external(env, value, &raw) != napi_ok) return nullptr;
  return static_cast<Session*>(raw);
}

struct Io {
  Handle pipe, event, cancelled, withdrawal;
  Deadline limit{};
  OVERLAPPED operation{};
  std::vector<unsigned char> data;
  DWORD count = 0;
  bool writing = false;
};

DWORD WINAPI drain_cancelled(void* raw) {
  auto* pending = static_cast<Io*>(raw);
  if (WaitForSingleObject(pending->event.value, INFINITE) == WAIT_OBJECT_0) delete pending;
  return 0;
}

// A cancelled OVERLAPPED can still be owned by the kernel. Keep both its
// storage and its pipe handle alive off the JS thread until completion.
void retire(std::unique_ptr<Io>& io) {
  CancelIoEx(io->pipe.value, &io->operation);
  // A cancellation request or failed status query proves nothing about
  // ownership of the OVERLAPPED storage. Its event is private to this I/O.
  if (WaitForSingleObject(io->event.value, 0) != WAIT_OBJECT_0) {
    auto* pending = io.release();
    // Pin the module before scheduling cleanup. If scheduling is unavailable,
    // retain the bounded request until exit instead of releasing live storage.
    HMODULE module = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(&drain_cancelled), &module)) {
      QueueUserWorkItem(drain_cancelled, pending, WT_EXECUTELONGFUNCTION);
    }
  }
}

bool connected(HANDLE server) {
  auto io = std::make_unique<Io>();
  io->pipe = duplicate(server, 0, DUPLICATE_SAME_ACCESS);
  io->event = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (!io->pipe || !io->event) return false;
  io->operation.hEvent = io->event.value;
  if (ConnectNamedPipe(io->pipe.value, &io->operation)) return true;
  const auto error = GetLastError();
  if (error == ERROR_PIPE_CONNECTED) return true;
  if (error == ERROR_IO_PENDING) retire(io);
  return false;
}

DWORD wait_io(const Io& io) {
  const HANDLE handles[] = {io.withdrawal.value, io.cancelled.value, io.event.value};
  for (;;) {
    const auto left = remaining(io.limit);
    if (!left) return WAIT_TIMEOUT;
    const auto state = WaitForMultipleObjects(3, handles, FALSE, left < 50 ? left : 50);
    if (state != WAIT_TIMEOUT) return state;
  }
}

bool transfer(std::unique_ptr<Io>& io, Session& session) {
  std::unique_lock lock(session.mutex);
  if (!session.permits_io_locked(io->writing)) return false;
  if (!remaining(io->limit) || !unsignalled(io->withdrawal.value) || !unsignalled(io->cancelled.value)) return false;
  io->operation.hEvent = io->event.value;
  const DWORD size = static_cast<DWORD>(io->data.size());
  const BOOL completed = io->writing ?
    WriteFile(io->pipe.value, io->data.data(), size, &io->count, &io->operation) :
    ReadFile(io->pipe.value, io->data.data(), size, &io->count, &io->operation);
  const auto error = completed ? ERROR_SUCCESS : GetLastError();
  lock.unlock();
  if (!completed) {
    if (error != ERROR_IO_PENDING) return false;
    if (wait_io(*io) != WAIT_OBJECT_0 + 2 ||
        !GetOverlappedResult(io->pipe.value, &io->operation, &io->count, FALSE)) {
      retire(io);
      return false;
    }
  }
  return remaining(io->limit) && unsignalled(io->withdrawal.value) && unsignalled(io->cancelled.value) &&
    io->count > 0 && io->count <= size && (!io->writing || io->count == size);
}

std::unique_ptr<Io> make_io(Session& session, bool writing, ULONGLONG deadline) {
  std::lock_guard lock(session.mutex);
  if (!session.permits_io_locked(writing)) return nullptr;
  auto io = std::make_unique<Io>();
  io->pipe = duplicate((writing ? session.input : session.output).value, 0, DUPLICATE_SAME_ACCESS);
  io->event = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  io->cancelled = duplicate(session.cancelled.value, SYNCHRONIZE);
  io->withdrawal = duplicate(session.withdrawal.value, SYNCHRONIZE);
  auto requested = bounded(deadline);
  io->limit = {requested.utc < session.limit.utc ? requested.utc : session.limit.utc,
    requested.ticks < session.limit.ticks ? requested.ticks : session.limit.ticks};
  io->writing = writing;
  if (!io->pipe || !io->event || !io->cancelled || !io->withdrawal) return nullptr;
  return io;
}

napi_value start(napi_env env, napi_callback_info info) {
  napi_value args[10];
  // executable, config, systemRoot, endpoint, container, withdrawal, mutex, deadline, gate
  if (!arguments(env, info, 9, args)) return null_value(env);
  std::wstring executable, config, root, endpoint, container;
  bool lossless = false;
  uint64_t rawEvent = 0, rawMutex = 0;
  ULONGLONG deadline = 0;
  if (!string_value(env, args[0], executable) || !absolute_dos(executable) ||
      executable.size() < 11 || _wcsicmp(executable.c_str() + executable.size() - 11, L"\\docker.exe") != 0 ||
      !string_value(env, args[1], config) || !absolute_dos(config) ||
      !string_value(env, args[2], root) || !absolute_dos(root) ||
      !string_value(env, args[3], endpoint) || (endpoint != L"npipe:////./pipe/docker_engine" &&
        endpoint != L"npipe:////./pipe/dockerDesktopLinuxEngine") ||
      !string_value(env, args[4], container) || !lower_hex(container) ||
      napi_get_value_bigint_uint64(env, args[5], &rawEvent, &lossless) != napi_ok || !lossless ||
      napi_get_value_bigint_uint64(env, args[6], &rawMutex, &lossless) != napi_ok || !lossless ||
      rawEvent == 0 || rawMutex == 0 || rawEvent == rawMutex ||
      !number(env, args[7], deadline)) return null_value(env);

  auto storage = std::make_unique<Session>();
  auto* session = storage.get();
  session->limit = bounded(deadline);
  session->withdrawal = duplicate(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(rawEvent)), SYNCHRONIZE);
  session->cancelled = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  session->changed = Handle(CreateEventW(nullptr, FALSE, FALSE, nullptr));
  auto inheritanceMutex = duplicate(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(rawMutex)),
    SYNCHRONIZE | MUTEX_MODIFY_STATE);
  Security security;
  Handle childInput, childOutput;
  Handle childError(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
    nullptr, OPEN_EXISTING, 0, nullptr));
  if (!session->live() || !session->changed || !inheritanceMutex || !childError || !private_security(security) ||
      !make_pipe(true, security, session->input, childInput) ||
      !make_pipe(false, security, session->output, childOutput)) return null_value(env);
  session->watchdog = Handle(reinterpret_cast<HANDLE>(
    _beginthreadex(nullptr, 0, watch_session, session, 0, nullptr)));
  if (!session->watchdog) return null_value(env);
  std::wstring command = quoted(executable) + L" --host " + quoted(endpoint) + L" --config " +
    quoted(config) + L" container start --attach --interactive " + quoted(container);
  std::wstring environment = L"SystemRoot=" + root;
  environment.push_back(L'\0');
  environment.push_back(L'\0');

  // Brand the one original native session before the first gate, so a
  // narrower deadline observed by its callback reaches the watchdog there.
  napi_value result;
  if (napi_create_external(env, session, [](napi_env, void* raw, void*) {
        delete static_cast<Session*>(raw);
      }, nullptr, &result) != napi_ok) return null_value(env);
  storage.release();
  struct Finish {
    Session* session;
    bool started = false;
    ~Finish() { if (!started) session->close(true); }
  } finish{session};
  if (napi_type_tag_object(env, result, &kSessionTag) != napi_ok ||
      !session->authorize(env, args[8], result)) return null_value(env);
  PROCESS_INFORMATION process{};
  {
    InheritanceLock lock;
    if (!lock.acquire(inheritanceMutex.value, *session)) return null_value(env);
    // These are the only inheritable copies. Destroy them before unlocking,
    // with no JS call between creation and cleanup.
    auto inheritedInput = inherit_copy(childInput.value);
    auto inheritedOutput = inherit_copy(childOutput.value);
    auto inheritedError = inherit_copy(childError.value);
    if (!inheritedInput || !inheritedOutput || !inheritedError) return null_value(env);
    HANDLE handles[] = {inheritedInput.value, inheritedOutput.value, inheritedError.value};
    Attributes inheritedAttributes;
    if (!inheritedAttributes.initialize() || !inheritedAttributes.set(handles)) return null_value(env);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = inheritedAttributes.value;
    if (!session->live() ||
        !CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
          CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
          environment.data(), config.c_str(), &startup.StartupInfo, &process)) return null_value(env);
  }

  Handle thread(process.hThread);
  {
    std::lock_guard lock(session->mutex);
    session->process = Handle(process.hProcess);
    if (!session->live_locked()) return null_value(env);
  }
  childInput.reset();
  childOutput.reset();
  childError.reset();
  if (!session->authorize(env, args[8], result)) return null_value(env);
  {
    std::lock_guard lock(session->mutex);
    if (!session->live_locked() || ResumeThread(thread.value) != 1) return null_value(env);
  }
  finish.started = true;
  return result;
}

struct ReadWork {
  Session* session;
  napi_ref keep;
  napi_deferred deferred;
  napi_async_work work;
  std::unique_ptr<Io> io;
  bool ok = false;
};

napi_value read(napi_env env, napi_callback_info info) {
  napi_value args[4], promise, name;
  ULONGLONG max = 0, deadline = 0;
  if (!arguments(env, info, 3, args)) return null_value(env);
  auto* session = session_value(env, args[0]);
  if (!session || session->reading || !session->live() || !number(env, args[1], max) ||
      max > kReadLimit || !number(env, args[2], deadline)) return null_value(env);
  auto io = make_io(*session, false, deadline);
  if (!io) return null_value(env);
  io->data.resize(static_cast<size_t>(max));
  auto work = std::make_unique<ReadWork>();
  work->session = session;
  work->io = std::move(io);
  if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
      napi_create_string_utf8(env, "HOME pipe read", NAPI_AUTO_LENGTH, &name) != napi_ok ||
      napi_create_reference(env, args[0], 1, &work->keep) != napi_ok) return null_value(env);

  const auto queued = napi_create_async_work(env, nullptr, name,
    [](napi_env, void* data) {
      auto* request = static_cast<ReadWork*>(data);
      request->ok = transfer(request->io, *request->session);
    },
    [](napi_env env, napi_status status, void* data) {
      std::unique_ptr<ReadWork> request(static_cast<ReadWork*>(data));
      request->session->reading = false;
      napi_value results = null_value(env);
      if (status == napi_ok && request->ok && request->session->permits_io(false) && request->io &&
          remaining(request->io->limit)) {
        napi_value bytes;
        if (napi_create_buffer_copy(env, request->io->count, request->io->data.data(), nullptr, &bytes) == napi_ok) {
          results = bytes;
        }
      }
      napi_resolve_deferred(env, request->deferred, results);
      napi_delete_reference(env, request->keep);
      napi_delete_async_work(env, request->work);
    }, work.get(), &work->work);
  if (queued != napi_ok || napi_queue_async_work(env, work->work) != napi_ok) {
    if (queued == napi_ok) napi_delete_async_work(env, work->work);
    napi_delete_reference(env, work->keep);
    napi_resolve_deferred(env, work->deferred, null_value(env));
    return promise;
  }
  session->reading = true;
  work.release();
  return promise;
}

napi_value write(napi_env env, napi_callback_info info) {
  napi_value args[4], receiver, payload, input, expiry;
  ULONGLONG deadline = 0;
  if (!arguments(env, info, 3, args)) return null_value(env);
  auto* session = session_value(env, args[0]);
  if (!session || session->writing || !session->live() || !number(env, args[1], deadline)) return null_value(env);
  auto io = make_io(*session, true, deadline);
  if (!io || !remaining(io->limit)) return null_value(env);
  session->writing = true;
  struct Clear { Session* session; ~Clear() { session->writing = false; } } clear{session};
  void* bytes = nullptr;
  size_t length = 0;
  bool isBuffer = false;
  if (napi_get_undefined(env, &receiver) != napi_ok ||
      napi_call_function(env, receiver, args[2], 0, nullptr, &payload) != napi_ok ||
      napi_get_named_property(env, payload, "bytes", &input) != napi_ok ||
      napi_get_named_property(env, payload, "expires", &expiry) != napi_ok ||
      !number(env, expiry, deadline) || napi_is_buffer(env, input, &isBuffer) != napi_ok || !isBuffer ||
      napi_get_buffer_info(env, input, &bytes, &length) != napi_ok ||
      !bytes || length == 0 || length > kWriteLimit) return null_value(env);
  {
    std::lock_guard lock(session->mutex);
    if (!session->tighten_locked(bounded(deadline))) return null_value(env);
  }
  narrow(io->limit, deadline);
  const auto* begin = static_cast<unsigned char*>(bytes);
  io->data.assign(begin, begin + length);
  if (!transfer(io, *session)) {
    session->close(true);
    return null_value(env);
  }
  napi_value result;
  return napi_create_uint32(env, io->count, &result) == napi_ok ? result : null_value(env);
}

napi_value status(napi_env env, napi_callback_info info) {
  napi_value args[2], result, pid, stamp, phase, code;
  if (!arguments(env, info, 1, args)) return null_value(env);
  auto* session = session_value(env, args[0]);
  if (!session) return null_value(env);
  FILETIME created{}, exited{}, kernel{}, user{};
  DWORD processId = 0, exitCode = 0;
  ClientState state;
  {
    std::lock_guard lock(session->mutex);
    state = session->client_locked(exitCode);
    if (!session->live_locked() || state == ClientState::unknown ||
        !(processId = GetProcessId(session->process.value)) ||
        !GetProcessTimes(session->process.value, &created, &exited, &kernel, &user)) return null_value(env);
  }
  const char* name = state == ClientState::running ? "running" : "exited";
  if (napi_create_object(env, &result) != napi_ok ||
      napi_create_uint32(env, processId, &pid) != napi_ok ||
      napi_create_bigint_uint64(env, filetime(created), &stamp) != napi_ok ||
      napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &phase) != napi_ok ||
      (state == ClientState::exited ? napi_create_uint32(env, exitCode, &code) : napi_get_null(env, &code)) != napi_ok ||
      napi_set_named_property(env, result, "pid", pid) != napi_ok ||
      napi_set_named_property(env, result, "created", stamp) != napi_ok ||
      napi_set_named_property(env, result, "phase", phase) != napi_ok ||
      napi_set_named_property(env, result, "exitCode", code) != napi_ok) return null_value(env);
  return result;
}

napi_value close(napi_env env, napi_callback_info info) {
  napi_value args[3], result;
  bool abandon = false;
  if (!arguments(env, info, 2, args) || napi_get_value_bool(env, args[1], &abandon) != napi_ok) return null_value(env);
  auto* session = session_value(env, args[0]);
  if (!session) return null_value(env);
  const auto* disposition = session->close(abandon);
  return napi_create_string_utf8(env, disposition, NAPI_AUTO_LENGTH, &result) == napi_ok ? result : null_value(env);
}

napi_value tighten(napi_env env, napi_callback_info info) {
  napi_value args[3], result;
  ULONGLONG expiry = 0;
  if (!arguments(env, info, 2, args) || !number(env, args[1], expiry)) return null_value(env);
  auto* session = session_value(env, args[0]);
  if (!session) return null_value(env);
  std::lock_guard lock(session->mutex);
  const bool live = session->tighten_locked(bounded(expiry));
  return napi_get_boolean(env, live, &result) == napi_ok ? result : null_value(env);
}

napi_value cleanup(napi_env env, napi_callback_info info) {
  napi_value args[2], result, phase, pid, stamp;
  if (!arguments(env, info, 1, args)) return null_value(env);
  auto* session = session_value(env, args[0]);
  if (!session) return null_value(env);
  const char* disposition;
  DWORD processId = 0;
  FILETIME created{}, exited{}, kernel{}, user{};
  {
    std::lock_guard lock(session->mutex);
    if (!session->closed) return null_value(env);
    disposition = session->disposition_locked();
    if (session->process && (!(processId = GetProcessId(session->process.value)) ||
        !GetProcessTimes(session->process.value, &created, &exited, &kernel, &user))) return null_value(env);
  }
  if (napi_create_object(env, &result) != napi_ok ||
      napi_create_string_utf8(env, disposition, NAPI_AUTO_LENGTH, &phase) != napi_ok ||
      napi_create_uint32(env, processId, &pid) != napi_ok ||
      napi_create_bigint_uint64(env, filetime(created), &stamp) != napi_ok ||
      napi_set_named_property(env, result, "disposition", phase) != napi_ok ||
      napi_set_named_property(env, result, "pid", pid) != napi_ok ||
      napi_set_named_property(env, result, "created", stamp) != napi_ok) return null_value(env);
  return result;
}

template<napi_value (*Method)(napi_env, napi_callback_info)>
napi_value guarded(napi_env env, napi_callback_info info) noexcept {
  try { return Method(env, info); } catch (...) { return null_value(env); }
}
} // namespace

NAPI_MODULE_INIT() {
  const napi_property_descriptor exports_spec[] = {
    {"start", nullptr, guarded<start>, nullptr, nullptr, nullptr, napi_enumerable, nullptr},
    {"read", nullptr, guarded<read>, nullptr, nullptr, nullptr, napi_enumerable, nullptr},
    {"write", nullptr, guarded<write>, nullptr, nullptr, nullptr, napi_enumerable, nullptr},
    {"status", nullptr, guarded<status>, nullptr, nullptr, nullptr, napi_enumerable, nullptr},
    {"close", nullptr, guarded<close>, nullptr, nullptr, nullptr, napi_enumerable, nullptr},
    {"tighten", nullptr, guarded<tighten>, nullptr, nullptr, nullptr, napi_enumerable, nullptr},
    {"cleanup", nullptr, guarded<cleanup>, nullptr, nullptr, nullptr, napi_enumerable, nullptr}
  };
  if (napi_define_properties(env, exports, sizeof(exports_spec) / sizeof(exports_spec[0]), exports_spec) != napi_ok) return nullptr;
  return exports;
}
