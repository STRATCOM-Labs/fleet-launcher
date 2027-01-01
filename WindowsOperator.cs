// Static Windows operator source. No Main, installation, service or worker
// credential path. Compile only through a separately approved Windows build.
using Microsoft.Win32.SafeHandles;
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Fleet.Operator
{
    internal sealed class WindowsOperator
    {
        private readonly WindowsSigner signer;
        private readonly SecurityIdentifier principal, worker;
        private readonly Func<bool> current;
        private readonly long installation, repository;
        private readonly string node, permission;
        private int issued;

        internal WindowsOperator(WindowsSigner signer, SecurityIdentifier principal,
            SecurityIdentifier worker, long installation, long repository, string node,
            string permission, Func<bool> current)
        {
            Require(signer != null && principal != null && worker != null && !principal.Equals(worker));
            Require(installation > 0 && repository > 0 && !String.IsNullOrEmpty(node));
            Require((permission == "contents" || permission == "issues") && current != null);
            this.signer = signer;
            this.principal = principal;
            this.worker = worker;
            this.installation = installation;
            this.repository = repository;
            this.node = node;
            this.permission = permission;
            this.current = current;
            Demand();
        }

        private static void Require(bool ok)
        {
            if (!ok) throw new InvalidOperationException("held");
        }

        private void Demand()
        {
            using var impersonating = WindowsIdentity.GetCurrent(true);
            using var caller = WindowsIdentity.GetCurrent();
            Require(impersonating == null && caller.IsAuthenticated &&
                principal.Equals(caller.User) && current());
        }

        internal void CheckContents(long expectedInstallation, long expectedRepository, string expectedNode)
        {
            Demand();
            Require(permission=="contents" && installation==expectedInstallation &&
                repository==expectedRepository && node==expectedNode);
        }

        internal WindowsSigner.Assertion SignAssertion(string version, long app, long iat,
            long exp, Func<bool> guard)
        {
            Demand();
            Require(Interlocked.Exchange(ref issued, 1) == 0);
            return signer.SignAssertion(version, app, iat, exp, guard);
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

        // The supervisor retains the original process object. Never open an
        // arbitrary PID supplied in a frame or infer identity from its name.
        internal bool VerifyPeer(NamedPipeServerStream pipe, Process original, long createdUtcTicks)
        {
            Demand();
            Require(pipe.IsConnected && !original.HasExited &&
                original.StartTime.ToUniversalTime().Ticks == createdUtcTicks);
            Require(GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) && pid == original.Id);
            var caller = new NTAccount(pipe.GetImpersonationUserName());
            Require(worker.Equals(caller.Translate(typeof(SecurityIdentifier))) && !original.HasExited);
            return current();
        }

        internal async Task<NamedPipeServerStream> ListenOnce(string endpoint, Process original,
            long createdUtcTicks, Func<bool> guard, CancellationToken stop, Func<bool> ready)
        {
            Demand();
            Require(permission == "contents" && stop.CanBeCanceled && endpoint.Length == 64 &&
                endpoint.Any(c => c != '0') && endpoint.All(c => "0123456789abcdef".Contains(c)));
            var acl = new PipeSecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            acl.AddAccessRule(new PipeAccessRule(principal, PipeAccessRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(worker, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            stop.ThrowIfCancellationRequested();
            Require(guard());
            const PipeOptions firstInstance = (PipeOptions)0x00080000;
            var pipe = NamedPipeServerStreamAcl.Create("fleet-operator-" + endpoint, PipeDirection.InOut,
                1, PipeTransmissionMode.Byte, firstInstance | PipeOptions.Asynchronous | PipeOptions.WriteThrough,
                65536, 65536, acl, HandleInheritability.None, (PipeAccessRights)0);
            try
            {
                var pending = pipe.WaitForConnectionAsync(stop);
                Demand();
                Require(!pending.IsCanceled && !pending.IsFaulted && guard() && ready());
                await pending.ConfigureAwait(false);
                Require(VerifyPeer(pipe, original, createdUtcTicks) && guard());
                return pipe;
            }
            catch { pipe.Dispose(); throw new InvalidOperationException("held"); }
        }

        // Only a supervisor-retained, already authenticated, synchronous writer
        // is accepted. No handle discovery, transfer, redirection or second hop.
        internal Action<byte[], Func<bool>> OriginalOutput(PipeStream output, Func<PipeStream, bool> enrolled)
        {
            Demand();
            Require(output.CanWrite && !output.CanRead && !output.IsAsync && enrolled(output));
            var original = output.SafePipeHandle;
            int busy = 0;
            return (line, guard) =>
            {
                Require(Interlocked.CompareExchange(ref busy, 1, 0) == 0);
                Demand();
                Require(line.Length > 1 && line.Length <= 65537 && line[^1] == 10 &&
                    Array.IndexOf(line, (byte)10) == line.Length - 1);
                Require(output.IsConnected && !original.IsClosed && !original.IsInvalid &&
                    ReferenceEquals(original, output.SafePipeHandle) && enrolled(output) && guard());
                output.Write(line, 0, line.Length);
                output.Flush();
                Interlocked.Exchange(ref busy, 0);
            };
        }

        // Exactly one installation exchange per signer decision. The trusted
        // client receives only this repository's scoped lease inside the
        // operator. There is no public token getter or generic request export.
        private int exchanged;
        private AuthenticationHeaderValue authorization;
        private DateTimeOffset until;
        private string fullName;
        internal async Task<DateTimeOffset> Exchange(WindowsSigner.Assertion assertion, Func<bool> guard,
            CancellationToken stop)
        {
            Demand();
            Require(stop.CanBeCanceled && issued == 1 && Interlocked.Exchange(ref exchanged, 1) == 0);
            using var client = new HttpClient(new HttpClientHandler {
                AllowAutoRedirect = false, UseCookies = false, UseDefaultCredentials = false,
                UseProxy = false, AutomaticDecompression = DecompressionMethods.None
            }) { MaxResponseContentBufferSize = 65536 };
            using var request = new HttpRequestMessage(HttpMethod.Post,
                new Uri("https://api.github.com/app/installations/" +
                    installation.ToString(CultureInfo.InvariantCulture) + "/access_tokens"));
            request.Headers.UserAgent.ParseAdd("fleet-launcher");
            request.Headers.Accept.ParseAdd("application/vnd.github+json");
            var permissions = new System.Collections.Generic.Dictionary<string,string> {
                { "metadata", "read" }, { permission, "write" }
            };
            request.Content = new StringContent(JsonSerializer.Serialize(new {
                repository_ids = new[] { repository }, permissions
            }), Encoding.UTF8, "application/json");
            try
            {
                assertion.Consume(bytes => request.Headers.Authorization =
                    new AuthenticationHeaderValue("Bearer", Encoding.ASCII.GetString(bytes)));
                stop.ThrowIfCancellationRequested();
                Demand();
                Require(guard());
                using var response = await client.SendAsync(request, stop).ConfigureAwait(false);
                Require(response.StatusCode == HttpStatusCode.Created);
                using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(stop).ConfigureAwait(false));
                var value = body.RootElement;
                var repos = value.GetProperty("repositories");
                var access = value.GetProperty("permissions");
                Require(repos.GetArrayLength() == 1 && repos[0].GetProperty("id").GetInt64() == repository &&
                    repos[0].GetProperty("node_id").GetString() == node && repos[0].GetProperty("private").GetBoolean());
                Require(access.EnumerateObject().Count() == 2 && access.GetProperty("metadata").GetString() == "read" &&
                    access.GetProperty(permission).GetString() == "write");
                var expires = value.GetProperty("expires_at").GetDateTimeOffset();
                var now = DateTimeOffset.UtcNow;
                Require(expires > now && expires <= now.AddHours(1));
                var ephemeral = value.GetProperty("token").GetString();
                Require(!String.IsNullOrWhiteSpace(ephemeral));
                Demand();
                stop.ThrowIfCancellationRequested();
                string name = repos[0].GetProperty("full_name").GetString();
                Require(System.Text.RegularExpressions.Regex.IsMatch(name,
                    @"\A[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\z"));
                fullName = name;
                until = expires;
                authorization = new AuthenticationHeaderValue("Bearer", ephemeral);
                return until;
            }
            catch { throw new InvalidOperationException("held"); }
            finally { assertion.Dispose(); }
        }

        // Fixed operations only. The existing JS authority builds the typed
        // variables and validates every response. No URI or query argument.
        private async Task<JsonElement> Send(HttpMethod verb, string route, object payload,
            Func<bool> guard, CancellationToken stop)
        {
            Demand();
            Require(stop.CanBeCanceled && authorization != null && until > DateTimeOffset.UtcNow);
            using var client = new HttpClient(new HttpClientHandler {
                AllowAutoRedirect = false, UseCookies = false, UseDefaultCredentials = false,
                UseProxy = false, AutomaticDecompression = DecompressionMethods.None
            }) { MaxResponseContentBufferSize = 8388608 };
            using var request = new HttpRequestMessage(verb, new Uri("https://api.github.com" + route));
            request.Headers.UserAgent.ParseAdd("fleet-launcher");
            request.Headers.Accept.ParseAdd("application/vnd.github+json");
            if (payload != null) request.Content = new StringContent(JsonSerializer.Serialize(payload),
                Encoding.UTF8, "application/json");
            request.Headers.Authorization = authorization;
            try
            {
                stop.ThrowIfCancellationRequested();
                Demand();
                Require(authorization != null && until > DateTimeOffset.UtcNow && guard());
                using var response = await client.SendAsync(request, stop).ConfigureAwait(false);
                var expected = route == "/graphql" || verb == HttpMethod.Get
                    ? HttpStatusCode.OK : HttpStatusCode.Created;
                Require(response.StatusCode == expected);
                using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(stop).ConfigureAwait(false));
                Demand();
                Require(authorization != null && until > DateTimeOffset.UtcNow);
                return document.RootElement.Clone();
            }
            catch { authorization = null; throw new InvalidOperationException("held"); }
        }

        internal object Repository()
        {
            Demand();
            Require(permission == "issues" && authorization != null && until > DateTimeOffset.UtcNow);
            return new { number = repository, node, fullName };
        }

        private string ledger, journal;
        internal void BindRefs(string ledgerId, string journalId)
        {
            Demand();
            Require(permission == "contents" && ledger == null && journal == null &&
                !String.IsNullOrEmpty(ledgerId) && !String.IsNullOrEmpty(journalId) &&
                ledgerId != journalId && ledgerId != node && journalId != node);
            ledger = ledgerId;
            journal = journalId;
        }

        internal Task<JsonElement> View(JsonElement variables, Func<bool> guard, CancellationToken stop)
        {
            Require(permission == "contents" && ledger != null &&
                variables.GetProperty("ledger").GetString() == ledger &&
                variables.GetProperty("journal").GetString() == journal);
            const string fragment = "... on Ref{id prefix repository{id isPrivate} target{oid}}";
            string declaration = "", fields = "", head = null;
            foreach (var item in new[] { ("work","ledger.json"), ("tasks","assignments.json"), ("log","authority.json") })
            {
                if (!variables.TryGetProperty(item.Item1, out var expression)) continue;
                Require(variables.GetProperty("repo").GetString() == node);
                var path = expression.GetString();
                Require(path.Length == 41 + item.Item2.Length && path.Substring(40) == ":" + item.Item2 &&
                    path.Take(40).All(c => "0123456789abcdef".Contains(c)));
                if (item.Item1 != "log")
                {
                    head ??= path.Substring(0,40);
                    Require(path.Substring(0,40) == head);
                }
                declaration += ",$" + item.Item1 + ":String!";
                if (fields.Length != 0) fields += " ";
                fields += item.Item1 + ":object(expression:$" + item.Item1 +
                    "){... on Blob{isBinary isTruncated text}}";
            }
            string objects = fields == "" ? "" : " repo:node(id:$repo){... on Repository{id isPrivate "+fields+"}}";
            string query = "query AuthorityView($ledger:ID!,$journal:ID!" +
                (fields == "" ? "" : ",$repo:ID!" + declaration) + "){ledger:node(id:$ledger){" +
                fragment + "} journal:node(id:$journal){" + fragment + "}" + objects + " rateLimit{remaining cost resetAt}}";
            return Send(HttpMethod.Post, "/graphql", new { query, variables }, guard, stop);
        }

        internal Task<JsonElement> Commit(JsonElement input, Func<bool> guard, CancellationToken stop)
        {
            string target = input.GetProperty("branch").GetProperty("id").GetString();
            Require(permission == "contents" && ledger != null && (target == ledger || target == journal));
            var additions = input.GetProperty("fileChanges").GetProperty("additions");
            string expectedHeadOid = input.GetProperty("expectedHeadOid").GetString();
            string path = target == ledger ? "ledger.json" : "authority.json";
            string headline = target == ledger ? "Advance task ledger" : "Preserve operator decision";
            Require(additions.GetArrayLength() == 1 && additions[0].GetProperty("path").GetString() == path &&
                input.GetProperty("message").GetProperty("headline").GetString() == headline &&
                expectedHeadOid.Length == 40 && expectedHeadOid.Any(c => c != '0') &&
                expectedHeadOid.All(c => "0123456789abcdef".Contains(c)));
            string contents = additions[0].GetProperty("contents").GetString();
            var variables = new { input = new { branch = new { id = target }, expectedHeadOid,
                message = new { headline }, fileChanges = new { additions = new[] { new { path, contents } } } } };
            const string query = "mutation LedgerCommit($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid} ref{id}}}";
            return Send(HttpMethod.Post, "/graphql", new { query, variables }, guard, stop);
        }

        internal Task<JsonElement> Issue(string action, JsonElement data, Func<bool> guard, CancellationToken stop)
        {
            Require(permission == "issues" && data.GetProperty("repositoryId").GetString() == node);
            string basePath = "/repos/" + fullName + "/issues";
            if (action == "create") return Send(HttpMethod.Post, basePath, new {
                title = data.GetProperty("title").GetString(), body = data.GetProperty("body").GetString()
            }, guard, stop);
            long number = data.GetProperty("number").GetInt64();
            Require(number > 0);
            string path = basePath + "/" + number.ToString(CultureInfo.InvariantCulture);
            if (action == "read") return Send(HttpMethod.Get, path, null, guard, stop);
            Require(action == "comment");
            return Send(HttpMethod.Post, path + "/comments",
                new { body = data.GetProperty("body").GetString() }, guard, stop);
        }

        internal void Withdraw() { authorization = null; }
    }

    // Worker-side operation for an ALREADY isolated, supervised Windows
    // worker. The operator process cannot perform this call. No token
    // acquisition, new logon, impersonation, or fallback to another account.
    internal sealed class WindowsWorker
    {
        private readonly SecurityIdentifier worker, principal;
        private readonly string image, directory, digest, profile, prompt;
        private readonly string[] arguments;
        private readonly Func<bool> current;
        private int consumed;
        private readonly int session;

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsTokenRestricted(SafeAccessTokenHandle token);

        internal WindowsWorker(SecurityIdentifier worker, SecurityIdentifier principal,
            string profile, string image, string digest, string directory,
            string prompt, string[] arguments, int session, Func<bool> current)
        {
            this.worker = worker;
            this.principal = principal;
            this.profile = profile;
            this.image = image;
            this.directory = directory;
            this.digest = digest;
            this.prompt = prompt;
            this.arguments = (string[])arguments.Clone();
            this.session = session;
            this.current = current;
            Demand();
        }

        internal static void CheckSession(int session)
        {
            using var process=Process.GetCurrentProcess();
            if (session<=0 || process.SessionId!=session || !Environment.UserInteractive)
                throw new InvalidOperationException("held");
        }

        internal static void CheckIdentity(bool impersonating,bool authenticated,bool matches,
            bool samePrincipal,bool unrestricted)
        {
            if (impersonating || !authenticated || !matches || samePrincipal || unrestricted)
                throw new InvalidOperationException("held");
        }

        internal static void DemandWorker(SecurityIdentifier worker,SecurityIdentifier principal,
            int session,Func<bool> current)
        {
            if (worker==null || principal==null || !current())
                throw new InvalidOperationException("held");
            CheckSession(session);
            using var impersonating = WindowsIdentity.GetCurrent(true);
            using var caller = WindowsIdentity.GetCurrent();
            CheckIdentity(impersonating!=null,caller.IsAuthenticated,worker.Equals(caller.User),
                principal.Equals(worker),!IsTokenRestricted(caller.AccessToken));
        }

        private void Demand() => DemandWorker(worker,principal,session,current);

        // Inputs are checked against the exact approved invocationSpec, bound
        // before any frame is accepted. No environment from the operator.
        internal Process Open(string executable, string[] argv, string cwd, Func<bool> guard)
        {
            Demand();
            bool claude = profile == "claude-enterprise";
            if ((!claude && profile != "opencode-go") ||
                executable != image || directory != cwd ||
                !Path.IsPathFullyQualified(image) || !Path.IsPathFullyQualified(directory) ||
                Path.GetFileName(image) != (claude ? "claude.exe" : "opencode.exe") ||
                !arguments.SequenceEqual(argv, StringComparer.Ordinal) ||
                (claude ? arguments.Length != 5 || arguments[0] != "--session-id" ||
                    !Guid.TryParseExact(arguments[1], "D", out _) ||
                    arguments[2] != prompt || arguments[3] != "--mcp-config" :
                    arguments.Length != 0))
                throw new InvalidOperationException("held");
            // The supervisor must already have checked link-free component
            // identities and restricted the inheritable handles to this console.
            using var stream = File.Open(image, FileMode.Open, FileAccess.Read, FileShare.Read);
            string actual = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)).ToLowerInvariant();
            if (actual != digest || Console.IsInputRedirected || Console.IsOutputRedirected ||
                Console.IsErrorRedirected || Interlocked.Exchange(ref consumed, 1) != 0)
                throw new InvalidOperationException("held");
            var spec = new ProcessStartInfo(image) {
                WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = false
            };
            foreach (var argument in arguments) spec.ArgumentList.Add(argument);
            spec.Environment.Clear();
            spec.Environment["SYSTEMDRIVE"] = "C:";
            spec.Environment["SYSTEMROOT"] = @"C:\Windows";
            spec.Environment["WINDIR"] = @"C:\Windows";
            foreach (var key in new[] { "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "PATH",
                "TEMP", "TMP", "USERDOMAIN", "USERNAME", "USERPROFILE" }) spec.Environment[key] = "";
            Demand();
            if (!guard()) throw new InvalidOperationException("held");
            Demand();
            return Process.Start(spec) ?? throw new InvalidOperationException("held");
        }
    }
}
