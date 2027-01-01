// Static managed half of operator-entry.mjs. Build and invocation are separate
// operator decisions. There is no service installer, loader or child launcher.
using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Fleet.Operator
{
    internal sealed class WindowsEntry
    {
        // Supplied only by the already authenticated operator supervisor.
        // Current checks the original immutable record, process and handle
        // incarnations, custody, revocation and deadline, including on exit.
        internal sealed record Endpoint(JsonElement Ticket, Process Original,
            long CreatedUtcTicks, JsonElement Worker, PipeStream Restricted,
            PipeStream Writer, EventWaitHandle Ready, Func<bool> Current);
        // The approved supervisor supplies one initial process and, for cold
        // startup only, a one-use feed of subsequent authenticated observations.
        // No MCP process or PID is predicted before the native launch.
        internal sealed record Observed(Endpoint Attached, Process Client, string LaunchSeal,
            string Invocation, bool ServiceBound, Func<bool> Current);
        internal sealed class Supervision
        {
            private readonly TaskCompletionSource<Observed> next =
                new(TaskCreationOptions.RunContinuationsAsynchronously);
            private string invocation;
            private int armed, used, received, disputed;
            internal bool Clear => Volatile.Read(ref disputed)==0;
            internal void Arm(string value)
            {
                Require(Pin(value) && Interlocked.Exchange(ref armed,1)==0);
                Volatile.Write(ref invocation,value);
            }
            internal bool Observe(Observed value)
            {
                string armedId=Volatile.Read(ref invocation);
                if(value==null || armedId==null || value.Invocation!=armedId)return false;
                // Claim the matching observation before examining its liveness.
                // A failed observation is a dispute, never another empty slot.
                if(Interlocked.Exchange(ref received,1)==0 && Clear)
                {
                    try
                    {
                        if(value.Current() && Clear && next.TrySetResult(value))return Clear;
                    }
                    catch { }
                }
                Interlocked.Exchange(ref disputed,1);
                next.TrySetCanceled();
                return false;
            }
            internal Observed Take(long expires,CancellationToken stop)
            {
                Require(Interlocked.Exchange(ref used,1)==0);
                long remaining=expires-Now();
                Require(remaining>0 && next.Task.Wait((int)Math.Min(remaining,30000L),stop) &&
                    Clear && Now()<expires);
                return next.Task.GetAwaiter().GetResult();
            }
        }
        internal sealed record Binding(string Seal, string Mode, JsonElement Plan,
            JsonElement Preflight, JsonElement Approval, JsonElement References,
            string RegistrationDirectory, Func<bool> Current, Endpoint Initial,
            Supervision Follow, int Count, string Prompt, string McpConfig);
        internal sealed record Custody(SecurityIdentifier Principal, SecurityIdentifier Worker,
            SecurityIdentifier Owner, string KeyName, Func<CngKey,bool> Enrolled,
            Process Node, long NodeCreated, PipeStream Requests, PipeStream Replies,
            Func<bool> Current);
        internal static bool Start(Binding b,Custody custody,CancellationToken stop)
        {
            // The supervisor owns the original Node process and exclusive pipe
            // ends. It independently attests the exact images and association.
            try
            {
                var node=custody.Node;
                bool Current()=>!stop.IsCancellationRequested && custody.Current() && b.Current() &&
                    !node.HasExited && node.StartTime.ToUniversalTime().Ticks==custody.NodeCreated &&
                    custody.Requests.IsConnected && custody.Replies.IsConnected;
                Require(Current() && stop.CanBeCanceled && !ReferenceEquals(custody.Requests,custody.Replies));
                var app=b.Plan.GetProperty("github");
                var signer=new WindowsSigner(custody.Principal,custody.Worker,custody.Owner,
                    custody.KeyName,Text(b.Plan,"key"),Number(app,"appId"),Current,custody.Enrolled);
                var op=new WindowsOperator(signer,custody.Principal,custody.Worker,
                    Number(app,"installationId"),Number(app,"repositoryNumber"),Text(app,"repositoryId"),
                    "contents",Current);
                return Run(op,b with {Current=Current},custody.Requests,custody.Replies,stop);
            }
            catch {return false;}
        }

        private string invocation, proposed, terminal, launchCreated, launchSeal, noLaunch, startReceipt;
        private long launchPid;
        private string[] arguments;
        private Observed observed;
        private Endpoint lane;
        private readonly System.Collections.Generic.List<string> receipts=new();
        private static string Canonical(object value) => JsonSerializer.Serialize(value,
            new JsonSerializerOptions {Encoder=System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping});
        private static string[] Invocation(JsonElement p,string profile,string prompt,string config)
        {
            Fields(p,"seal","profile","sessionId","argv");
            var args=p.GetProperty("argv").EnumerateArray().Select(x=>x.GetString()).ToArray();
            Require(Text(p,"profile")==profile);
            if(profile=="claude-enterprise")
            {
                string uuid=Text(p,"sessionId");
                Require(Guid.TryParseExact(uuid,"D",out var guid) && guid.ToString("D")==uuid &&
                    uuid[14]=='4' && "89ab".Contains(uuid[19]) &&
                    args.SequenceEqual(new[]{"--session-id",uuid,prompt,"--mcp-config",config}));
            }
            else Require(profile=="opencode-go" && p.GetProperty("sessionId").ValueKind==JsonValueKind.Null && args.Length==0);
            return args;
        }

        private object Observe(JsonElement p)
        {
            Require(index==1 && receipts.Count==1 && b.Count==2 && !registered &&
                launchPid>0 && observed==null && Text(p,"previous")==launchSeal &&
                Text(p,"receipt")==receipts[0] && Number(p,"pid")==launchPid &&
                Text(p,"created")==launchCreated);
            var original=lane;
            var o=b.Follow.Take(Math.Min(until,Math.Min(Number(b.Plan,"expires"),
                Math.Min(Number(b.Approval,"expires"),Number(b.Preflight,"expires")))),stop);
            Require(o.LaunchSeal==launchSeal && o.Invocation==invocation && o.Current() &&
                !o.Client.HasExited && o.Client.Id==launchPid &&
                o.Client.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture)==launchCreated);
            var t=o.Attached.Ticket;
            Require(Text(t,"mode")=="attached" && Text(t,"seal")!=launchSeal &&
                Text(t,"incarnation")!=Text(original.Ticket,"incarnation") &&
                !ReferenceEquals(o.Attached.Original,original.Original) &&
                !ReferenceEquals(o.Attached.Original,o.Client) &&
                o.Attached.Original.Id!=o.Client.Id && o.Attached.Original.Id!=original.Original.Id &&
                Number(t,"pid")==o.Attached.Original.Id && Number(t,"pid")!=launchPid &&
                !ReferenceEquals(o.Attached.Ready,original.Ready) &&
                o.Attached.CreatedUtcTicks>=o.Client.StartTime.ToUniversalTime().Ticks &&
                (Number(t,"parent")==launchPid ||
                    (Text(b.Plan,"profile")=="opencode-go" && o.ServiceBound)));
            observed=o;
            lane=o.Attached;
            Live(); CheckLane();
            return new {previous=launchSeal,receipt=receipts[0],pid=launchPid,created=launchCreated,
                verified=true,disputed=false,matching=1,
                workerCreated=o.Attached.CreatedUtcTicks.ToString(CultureInfo.InvariantCulture),
                seal=Text(t,"seal"),incarnation=Text(t,"incarnation"),
                worker=Number(t,"pid"),parent=Number(t,"parent"),serviceBound=o.ServiceBound};
        }



        private readonly WindowsOperator op;
        private readonly Binding b;
        private readonly Stream input, output;
        private readonly CancellationToken stop;
        private readonly CancellationTokenSource listener;
        private int index, serial;
        private bool started, reserved, committed, registered, bound, opened, connected;
        private WindowsSigner.Assertion assertion;
        private Task<NamedPipeServerStream> pending;
        private NamedPipeServerStream pipe;
        private Action<byte[], Func<bool>> disclose;
        private Task<int> read;
        private readonly byte[] buffer = new byte[65536];
        private object installation;
        private long until, last;
        private Endpoint Lane => lane;
        private static void Require(bool value)
        {
            if (!value) throw new InvalidOperationException("held");
        }

        private WindowsEntry(WindowsOperator op, Binding b, Stream input, Stream output,
            CancellationToken stop)
        {
            Require(stop.CanBeCanceled && input.CanRead && !input.CanWrite &&
                output.CanWrite && !output.CanRead && !ReferenceEquals(input,output));
            this.op = op;
            this.b=b; lane=b.Initial;
            this.input = input;
            this.output = output;
            this.stop = stop;
            listener = CancellationTokenSource.CreateLinkedTokenSource(stop);
            Require(b.Mode == "check" || (b.Mode == "run" && (b.Count is 1 or 2) && lane!=null && (b.Count==1 || (Text(lane.Ticket,"mode")=="startup" && b.Follow!=null))));
            Require(Text(b.Plan,"kind") == "contents" && b.Current());
        }

        private static string Text(JsonElement x, string name) =>
            x.GetProperty(name).GetString() ?? throw new InvalidOperationException("held");
        private static long Number(JsonElement x, string name) => x.GetProperty(name).GetInt64();
        private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        private static string Hash(string x) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(x))).ToLowerInvariant();
        private static bool Pin(string x) => x.Length == 64 && x.Any(c=>c!='0') &&
            x.All(c=>"0123456789abcdef".Contains(c));
        private void Live()
        {
            stop.ThrowIfCancellationRequested();
            var app=b.Plan.GetProperty("github");
            op.CheckContents(Number(app,"installationId"),Number(app,"repositoryNumber"),Text(app,"repositoryId"));
            Require(b.Current() && (b.Follow==null || b.Follow.Clear));
            long now = Now();
            Require(now>=last);
            last=now;
            Require(now >= Number(b.Preflight,"issued") && now < Number(b.Preflight,"expires"));
            if (b.Mode == "check") return;
            Require(b.Approval.GetProperty("current").GetBoolean() &&
                now >= Number(b.Plan,"issued") && now < Number(b.Plan,"expires") &&
                now >= Number(b.Approval,"issued") && now < Number(b.Approval,"expires"));
            if (installation != null) Require(now < until);
            if(registered && terminal==null) CheckLane();
        }
        private void CheckLane()
        {
            var e = Lane;
            if(observed!=null)
                Require(observed.Current() && !observed.Client.HasExited && observed.Client.Id==launchPid &&
                    observed.Client.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture)==launchCreated);
            Require(e.Current() && !e.Original.HasExited &&
                e.Original.Id == Number(e.Ticket,"pid") &&
                e.Original.StartTime.ToUniversalTime().Ticks == e.CreatedUtcTicks &&
                Now() < Number(e.Ticket,"expires"));
            Require(Text(e.Ticket,"mode") == "startup"
                ? e.Restricted != null && (noLaunch!=null || startReceipt!=null || e.Restricted.IsConnected) && e.Writer == null
                : Text(e.Ticket,"mode") == "attached" && e.Restricted == null &&
                    e.Writer != null && e.Writer.IsConnected && !e.Writer.IsAsync &&
                    e.Writer.CanWrite && !e.Writer.CanRead);
        }

        // Immutable one-way decisions in the existing protected enrollment
        // namespace. A partial write consumes its name. Never reopen or clear.
        private void Retain(string domain, string identity, string receipt)
        {
            Require(Pin(identity) && Pin(receipt));
            string directory = b.RegistrationDirectory;
            Require(Path.IsPathFullyQualified(directory) && Path.GetFullPath(directory) == directory);
            for (var dir = new DirectoryInfo(directory); dir != null; dir = dir.Parent)
                Require(dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) == 0);
            string file = Path.Combine(directory,domain+"-"+identity+".decision");
            Live();
            using var f = new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None,
                4096,FileOptions.WriteThrough);
            f.Write(Encoding.ASCII.GetBytes(receipt+"\n"));
            f.Flush(true);
            Live();
        }
        private void Enrollment(JsonElement p)
        {
            Require(Text(p,"binding") == Text(b.Approval,"binding") &&
                Text(p,"ticket") == Text(b.Approval,"ticket"));
        }

        private static void Fields(JsonElement item,params string[] names)
        {
            Require(item.ValueKind==JsonValueKind.Object &&
                item.EnumerateObject().Select(x=>x.Name).SequenceEqual(names,StringComparer.Ordinal));
        }
        private static string Started(string seal,string invocation,long pid,string created)
        {
            Require(Pin(seal) && Pin(invocation) && pid>0 && pid<=Int32.MaxValue &&
                Int64.TryParse(created,NumberStyles.None,CultureInfo.InvariantCulture,out long ticks) &&
                ticks>0 && ticks<=DateTime.MaxValue.Ticks &&
                ticks.ToString(CultureInfo.InvariantCulture)==created);
            return Hash(Canonical(new object[]{"worker-start/v1",seal,invocation,pid,created}));
        }
        private static void ValidateStart(JsonElement row,string seal,string invocation)
        {
            Fields(row,"seal","invocation","pid","created","confirmed","isolated","receipt");
            Require(Text(row,"seal")==seal && Text(row,"invocation")==invocation &&
                row.GetProperty("confirmed").GetBoolean() && row.GetProperty("isolated").GetBoolean() &&
                Text(row,"receipt")==Started(seal,invocation,Number(row,"pid"),Text(row,"created")));
        }

        private static JsonElement Read(Stream s)
        {
            var prefix = new byte[4];
            s.ReadExactly(prefix);
            int length = BinaryPrimitives.ReadInt32LittleEndian(prefix);
            Require(length is > 0 and <= 8388608);
            var bytes = new byte[length];
            s.ReadExactly(bytes);
            using var doc = JsonDocument.Parse(bytes);
            return doc.RootElement.Clone();
        }
        private static void Send(Stream s, object value)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(value);
            Require(bytes.Length is > 0 and <= 8388608);
            var prefix = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(prefix,bytes.Length);
            s.Write(prefix);
            s.Write(bytes);
            s.Flush();
        }

#if FLEET_WIRE_TESTS
        // Shared synthetic byte fixtures. A separate managed review may call
        // this method without opening a pipe, launching a client or using CNG.
        private const string WireOpen = "4F0000007B226964223A312C22616374696F6E223A226F70656E222C227061796C6F6164223A7B22696D616765223A2273616D706C65222C2261726773223A5B5D2C22637764223A2266697874757265227D7D";
        private const string WireGuard = "250000007B226964223A312C227374617465223A226775617264222C2276616C7565223A6E756C6C7D";
        private const string WirePeer = "650000007B226964223A322C22616374696F6E223A2270656572222C227061796C6F6164223A2231313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131227D";
        private const string WireLive = "220000007B226964223A322C227374617465223A226F6B222C2276616C7565223A747275657D";
        private const string WireConfirm = "2A0000007B226964223A312C22616374696F6E223A22636F6E6669726D222C227061796C6F6164223A747275657D";
        private const string WireStarted = "500100007B226964223A312C227374617465223A226F6B222C2276616C7565223A7B227365616C223A2231313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222C22696E766F636174696F6E223A2232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222C22706964223A3831302C2263726561746564223A22363338373330303030303030303030303131222C22636F6E6669726D6564223A747275652C2269736F6C61746564223A747275652C2272656365697074223A2238313764653166633734633834356263633431326363373338653037383835613634653435643663356564666335323630346530396234346531313538336265227D7D";

        internal static void CheckWireExamples()
        {
            static JsonElement Decode(string hex)
            {
                using var input=new MemoryStream(Convert.FromHexString(hex),false);
                var value=Read(input);
                Require(input.Position==input.Length);
                return value;
            }
            static void Encode(string hex,object value)
            {
                using var output=new MemoryStream();
                Send(output,value);
                Require(Convert.ToHexString(output.ToArray())==hex);
            }
            var open=Decode(WireOpen);
            Fields(open,"id","action","payload");
            Require(Number(open,"id")==1 && Text(open,"action")=="open");
            Fields(open.GetProperty("payload"),"image","args","cwd");
            Encode(WireGuard,new {id=1L,state="guard",value=(object)null});
            var peer=Decode(WirePeer);
            Fields(peer,"id","action","payload");
            string seal=new string('1',64),invocation=new string('2',64);
            Require(Number(peer,"id")==2 && Text(peer,"action")=="peer" &&
                Text(peer,"payload")==seal);
            Encode(WireLive,new {id=2L,state="ok",value=true});
            var confirm=Decode(WireConfirm);
            Fields(confirm,"id","action","payload");
            Require(Number(confirm,"id")==1 && Text(confirm,"action")=="confirm" &&
                confirm.GetProperty("payload").GetBoolean());
            const int pid=810;
            const string created="638730000000000011";
            var row=new {seal,invocation,pid,created,confirmed=true,isolated=true,
                receipt=Started(seal,invocation,pid,created)};
            Encode(WireStarted,new {id=1L,state="ok",value=row});
            ValidateStart(Decode(WireStarted).GetProperty("value"),seal,invocation);
        }
#endif

        private JsonElement Receive()
        {
            Live();
            var q = Read(input);
            Fields(q,"id","action","payload");
            Live();
            return q;
        }
        private void Reply(long id, object value) => Send(output,new {id,state="ok",value});
        private bool Confirm(long id)
        {
            Live();
            Send(output,new {id,state="guard",value=(object)null});
            for(int i=0;i<512;i++)
            {
                var nested = Receive();
                var action = Text(nested,"action");
                long n = Number(nested,"id");
                if(action == "confirm")
                {
                    Require(n == id && nested.GetProperty("payload").GetBoolean());
                    if(connected && terminal==null)
                        Require(op.VerifyPeer(pipe,Lane.Original,Lane.CreatedUtcTicks));
                    Live();
                    return true;
                }
                Require(n == ++serial && serial<=1000000);
                Reply(n,Inspect(action,nested.GetProperty("payload")));
            }
            throw new InvalidOperationException("held");
        }

        private object Inspect(string action, JsonElement p)
        {
            Live();
            switch (action)
            {
                case "ready": return true;
                case "preflight": return b.Preflight;
                case "approval":
                    Require(b.Mode=="run" && p.GetString()==Text(b.Approval,"binding"));
                    return b.Approval;
                case "installation": Require(installation!=null); return installation;
                case "endpoint":
                    Require(committed && p.GetString()==Text(b.Approval,"binding"));
                    CheckLane(); return Lane.Ticket;
                case "peer":
                    Require(connected && p.GetString()==Text(Lane.Ticket,"seal"));
                    return op.VerifyPeer(pipe,Lane.Original,Lane.CreatedUtcTicks);
                case "console":
                    Require(connected && Lane.Restricted!=null && p.GetString()==Text(Lane.Ticket,"seal"));
                    return Lane.Current();
                case "worker":
                    Require(connected && Lane.Restricted!=null &&
                        Number(p,"pid")==Number(Lane.Ticket,"pid") && Number(p,"parent")==Number(Lane.Ticket,"parent") &&
                        Text(p,"profile")==Text(b.Plan,"profile"));
                    return Lane.Worker;
                default: throw new InvalidOperationException("held");
            }
        }

        private object Invoke(long id,string action,JsonElement p)
        {
            if (!started)
            {
                Require(action=="begin" && Text(p,"seal")==b.Seal && Pin(b.Seal) &&
                    Text(p,"profile")==Text(b.Plan,"profile") && Text(p,"mode")==b.Mode &&
                    Number(p,"count")== (b.Mode=="check" ? 0 : b.Count));
                started=true;
                return b.Plan;
            }
            if (action is "ready" or "preflight" or "approval" or "installation" or
                "endpoint" or "peer" or "console" or "worker") return Inspect(action,p);
            Require(b.Mode=="run");
            var app=b.Plan.GetProperty("github");
            string binding=Text(b.Approval,"binding");
            switch(action)
            {
                case "reserve":
                    Enrollment(p);
                    Require(!reserved);
                    Retain("revision",Hash(JsonSerializer.Serialize(new object[]{
                        Text(b.Plan,"profile"),Text(b.Plan,"kind"),Number(app,"appId"),
                        Number(app,"installationId"),Text(app,"repositoryId"),Number(b.Plan,"revision")})),binding);
                    Retain("approval",Text(b.Approval,"ticket"),binding);
                    reserved=true;
                    return true;
                case "sign":
                    Require(reserved && assertion==null && Text(p,"key")==Text(b.Plan,"key") &&
                        Number(p,"app")==Number(app,"appId"));
                    assertion=op.SignAssertion(Text(p,"key"),Number(p,"app"),Number(p,"issued"),Number(p,"expires"),()=>Confirm(id));
                    return true;
                case "references": Require(reserved); return b.References;
                case "refs":
                    Require(!bound && assertion!=null && Text(p,"ledger")==Text(b.References,"ledger") &&
                        Text(p,"journal")==Text(b.References,"journal") &&
                        Text(b.References,"repository")==Text(app,"repositoryId"));
                    op.BindRefs(Text(p,"ledger"),Text(p,"journal"));
                    bound=true;
                    return true;
                case "exchange":
                {
                    Require(bound && assertion!=null && installation==null);
                    long issued=Now();
                    until=op.Exchange(assertion,()=>Confirm(id),stop).GetAwaiter().GetResult().ToUnixTimeMilliseconds();
                    installation=new {
                        kind=Text(app,"kind"),appId=Number(app,"appId"),installationId=Number(app,"installationId"),
                        repositoryId=Text(app,"repositoryId"),repositoryNumber=Number(app,"repositoryNumber"),
                        incarnation=Text(app,"incarnation"),issued,expires=until,authenticated=true,active=true,
                        operatorOnly=true, @private=true, repositoryCount=1,permissions=new {metadata="read",contents="write"}};
                    return until;
                }
                case "commit":
                    Enrollment(p);
                    Require(installation!=null && !committed);
                    Retain("enrolled",binding,Text(p,"receipt"));
                    committed=true;
                    return Text(p,"receipt");
                case "observe":return Observe(p);
                case "finish":
                    Require(committed && !registered && index==b.Count && receipts.Count==index &&
                        Text(p,"binding")==binding &&
                        p.GetProperty("receipts").EnumerateArray().Select(x=>x.GetString()).SequenceEqual(receipts));
                    string final=Hash(Canonical(new {binding,receipts}));
                    Retain("finished",binding,final);
                    return final;
                case "register":
                {
                    Require(committed && !registered && index<b.Count && (index==0||observed!=null));
                    CheckLane();
                    var t=Lane.Ticket;
                    foreach(var key in new[]{"mode","seal","endpoint","incarnation"})
                        Require(Text(p,key)==Text(t,key));
                    foreach(var key in new[]{"pid","parent","expires"})Require(Number(p,key)==Number(t,key));
                    registered=true;
                    string seal=Text(t,"seal"),incarnation=Text(t,"incarnation");
                    foreach(var key in new[]{seal,incarnation,Text(t,"endpoint")})Retain("peer",key,binding);
                    return new {seal,incarnation,created=Lane.CreatedUtcTicks.ToString(CultureInfo.InvariantCulture),retained=true};
                }
            }
            Require(committed && registered);
            return ServeLane(id,action,p);
        }

        private object ServeLane(long id,string action,JsonElement p)
        {
            var e=Lane;
            var t=e.Ticket;
            string seal=Text(t,"seal");
            if(action=="invocation")
            {
                Require(index==0 && e.Restricted!=null && !connected && invocation==null &&
                    Text(p,"seal")==seal && pending==null);
                arguments=Invocation(p,Text(b.Plan,"profile"),b.Prompt,b.McpConfig);
                invocation=Hash(Canonical(p));
                Retain("invocation",seal,invocation);
                Send(e.Restricted,new {action="invocation",seal,payload=p});
                var receipt=Read(e.Restricted);
                Fields(receipt,"seal","invocation");
                Require(Text(receipt,"seal")==seal && Text(receipt,"invocation")==invocation);
                return invocation;
            }
            if(action=="listen")
            {
                Require((e.Restricted==null || invocation!=null) && pending==null && pipe==null && Text(p,"endpoint")==Text(t,"endpoint") &&
                    Text(p,"created")==e.CreatedUtcTicks.ToString(CultureInfo.InvariantCulture));
                bool waiting=false,confirmed=false;
                bool Guard()
                {
                    Live();
                    if(!confirmed)confirmed=Confirm(id);
                    return confirmed;
                }
                pending=op.ListenOnce(Text(t,"endpoint"),e.Original,e.CreatedUtcTicks,Guard,listener.Token,
                    ()=>waiting=true);
                Require(waiting && confirmed && !pending.IsCompleted);
                return true;
            }
            if(action=="pending")
            {
                Require(p.GetString()==seal && pending!=null && !pending.IsCompleted && !listener.IsCancellationRequested);
                Live();
                return !pending.IsCompleted;
            }
            if(action=="cancel")
            {
                listener.Cancel();
                return true;
            }
            if(action=="accept")
            {
                Require(!connected && pending!=null && p.GetString()==seal);
                Live();
                Require(!pending.IsCompleted && e.Ready.Set());
                pipe=pending.GetAwaiter().GetResult();
                pending=null;
                connected=true;
                if(e.Writer!=null)
                    disclose=op.OriginalOutput(e.Writer,w=>ReferenceEquals(w,Lane.Writer) && e.Current());
                return op.VerifyPeer(pipe,e.Original,e.CreatedUtcTicks);
            }
            if(action=="close")return connected && terminal!=null;
            if(action=="dispose")
            {
                Require(connected && p.GetString()==seal);
                pipe.Dispose();
                disclose=null; pipe=null; read=null;
                registered=connected=opened=false;
                Require(terminal!=null && receipts.Count==index+1 && receipts[index]==terminal);
                proposed=terminal=null;
                index++;
                return true;
            }
            Require(connected && terminal==null && op.VerifyPeer(pipe,e.Original,e.CreatedUtcTicks));
            switch(action)
            {
                case "poll":
                    read??=pipe.ReadAsync(buffer,0,buffer.Length,stop);
                    if(!read.Wait(25,stop))return null;
                    int count=read.GetAwaiter().GetResult();
                    read=null;
                    Require(count>0);
                    return Convert.ToBase64String(buffer,0,count);
                case "control":
                {
                    Require(terminal==null && proposed==null);
                    var line=p.GetString();
                    if(line!="{\"accepted\":\""+seal+"\"}\n")
                    {
                        using var data=JsonDocument.Parse(line);
                        var challenge=Text(data.RootElement,"challenge");
                        var state=Text(data.RootElement,"state");
                        Require(Pin(challenge) && (e.Writer==null ?
                            (state=="requested" && opened && launchPid>0 && startReceipt!=null || state=="skipped" && !opened)
                            : state=="closed"));
                        Require(line==Canonical(new {state,challenge})+"\n");
                        proposed=Hash(Canonical(new[]{"peer-end/v1",seal,state,challenge}));
                    }
                    pipe.Write(Encoding.UTF8.GetBytes(line));
                    pipe.Flush();
                    return true;
                }
                case "skip":
                {
                    string challenge=Text(p,"challenge");
                    Require(e.Restricted!=null && !opened && launchPid==0 && noLaunch==null &&
                        Pin(challenge) && Text(p,"seal")==seal && Text(p,"invocation")==invocation &&
                        proposed==Hash(Canonical(new[]{"peer-end/v1",seal,"skipped",challenge})));
                    string receipt=Hash(Canonical(new[]{"no-launch/v1",seal,invocation,challenge}));
                    Retain("skip-intent",seal,receipt);
                    Require(Confirm(id));
                    Send(e.Restricted,new {action="skip",seal,invocation,challenge});
                    var ack=Read(e.Restricted);
                    Fields(ack,"seal","invocation","state","receipt");
                    Require(Text(ack,"seal")==seal && Text(ack,"invocation")==invocation &&
                        Text(ack,"state")=="skipped" && Text(ack,"receipt")==receipt);
                    noLaunch=receipt;
                    Retain("skipped",seal,receipt);
                    return receipt;
                }
                case "terminal":
                {
                    Require((Text(p,"state")=="skipped")== (noLaunch!=null));
                    Require(terminal==null && proposed!=null && Text(p,"seal")==seal &&
                        Text(p,"receipt")==proposed && proposed==Hash(Canonical(new[]{"peer-end/v1",
                            seal,Text(p,"state"),Text(p,"challenge")})));
                    Require(Confirm(id));
                    Retain("terminal",seal,proposed);
                    Require(op.VerifyPeer(pipe,e.Original,e.CreatedUtcTicks));
                    pipe.Write(Encoding.UTF8.GetBytes(Canonical(new {confirmed=proposed})+"\n"));
                    pipe.Flush();
                    terminal=proposed;
                    receipts.Add(terminal);
                    return terminal;
                }
                case "output":
                    Require(disclose!=null);
                    disclose(Encoding.UTF8.GetBytes(p.GetString()),()=>Confirm(id));
                    return true;
                case "open":
                {
                    Require(!opened && noLaunch==null && proposed==null && e.Restricted!=null && e.Writer==null);
                    Require(arguments!=null && p.GetProperty("args").EnumerateArray().Select(x=>x.GetString()).SequenceEqual(arguments));
                    opened=true;
                    launchSeal=seal;
                    b.Follow?.Arm(invocation);
                    Fields(p,"image","args","cwd");
                    Send(e.Restricted,new {action="open",seal,invocation,payload=p});
                    var challenge=Read(e.Restricted);
                    Fields(challenge,"seal","invocation","action");
                    Require(Text(challenge,"seal")==seal && Text(challenge,"invocation")==invocation &&
                        Text(challenge,"action")=="confirm");
                    Require(Confirm(id));
                    Send(e.Restricted,new {seal,invocation,confirmed=true});
                    var receipt=Read(e.Restricted);
                    ValidateStart(receipt,seal,invocation);
                    launchPid=Number(receipt,"pid");
                    launchCreated=Text(receipt,"created");
                    Require(launchPid!=e.Original.Id &&
                        Int64.Parse(launchCreated,CultureInfo.InvariantCulture)>=e.CreatedUtcTicks);
                    startReceipt=Text(receipt,"receipt");
                    Retain("worker-started",seal,startReceipt);
                    return receipt;
                }
                case "view":
                    Require(e.Writer!=null);
                    return op.View(p,()=>Confirm(id),stop).GetAwaiter().GetResult();
                case "advance":
                    Require(e.Writer!=null);
                    return op.Commit(p,()=>Confirm(id),stop).GetAwaiter().GetResult();
                default:throw new InvalidOperationException("held");
            }
        }

        // Separate, already restricted and authenticated worker principal.
        // The channel is pre-bound to the immutable launch decision. This code
        // does not acquire a token, change identity or accept another request.
        internal sealed record WorkerPolicy(SecurityIdentifier Worker, SecurityIdentifier Principal,
            string Profile, string Image, string Digest, string Directory, string Prompt,
            string McpConfig, string Seal, Func<bool> Current);
        internal sealed record WorkerOutcome(string State, Process Client, string Receipt);
        internal static WorkerOutcome StartWorker(WorkerPolicy policy,PipeStream slot)
        {
            Require(policy.Current() && Pin(policy.Seal) && slot.IsConnected);
            var message=Read(slot);
            Fields(message,"action","seal","payload");
            Require(Text(message,"action")=="invocation" && Text(message,"seal")==policy.Seal);
            var p=message.GetProperty("payload");
            Require(Text(p,"seal")==policy.Seal);
            var args=Invocation(p,policy.Profile,policy.Prompt,policy.McpConfig);
            var worker=new WindowsWorker(policy.Worker,policy.Principal,policy.Profile,policy.Image,
                policy.Digest,policy.Directory,policy.Prompt,args,policy.Current);
            Require(policy.Current());
            string invocation=Hash(Canonical(p));
            Send(slot,new {seal=policy.Seal,invocation});
            return RunWorker(worker,slot,policy.Seal,invocation,policy.Current);
        }
        private static WorkerOutcome RunWorker(WindowsWorker worker,PipeStream slot,string seal,string invocation,Func<bool> current)
        {
            Require(Pin(seal) && slot.IsConnected && current());
            var request=Read(slot);
            Require(Text(request,"seal")==seal && current());
            if(Text(request,"action")=="skip")
            {
                Fields(request,"action","seal","invocation","challenge");
                string challenge=Text(request,"challenge");
                Require(Text(request,"invocation")==invocation && Pin(challenge) && current());
                string skipReceipt=Hash(Canonical(new[]{"no-launch/v1",seal,invocation,challenge}));
                Send(slot,new {seal,invocation,state="skipped",receipt=skipReceipt});
                return new WorkerOutcome("skipped",null,skipReceipt);
            }
            Fields(request,"action","seal","invocation","payload");
            Require(Text(request,"action")=="open" && Text(request,"invocation")==invocation && current());
            var p=request.GetProperty("payload");
            Fields(p,"image","args","cwd");
            var child=worker.Open(Text(p,"image"),
                p.GetProperty("args").EnumerateArray().Select(x=>x.GetString()).ToArray(),Text(p,"cwd"),()=>{
                    Require(current());
                    Send(slot,new {seal,invocation,action="confirm"});
                    var reply=Read(slot);
                    Fields(reply,"seal","invocation","confirmed");
                    return Text(reply,"seal")==seal && Text(reply,"invocation")==invocation &&
                        reply.GetProperty("confirmed").GetBoolean() && current();
                });
            Require(!child.HasExited && current());
            int pid=child.Id;
            string created=child.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture);
            string receipt=Started(seal,invocation,pid,created);
            Require(!child.HasExited && current());
            Send(slot,new {seal,invocation,pid,created,confirmed=true,isolated=true,receipt});
            return new WorkerOutcome("requested",child,receipt);
        }

        // Borrowed handles and physical cancellation belong to the supervisor.
        // Closing the outer streams must unblock a synchronous read on withdrawal.
        private static bool Run(WindowsOperator op,Binding binding,Stream requests,
            Stream replies,CancellationToken stop)
        {
            WindowsEntry entry=null;
            try
            {
                entry=new WindowsEntry(op,binding,requests,replies,stop);
                while(true)
                {
                    var request=entry.Receive();
                    long id=Number(request,"id");
                    Require(id==++entry.serial && id<=1000000);
                    string action=Text(request,"action");
                    object result=entry.Invoke(id,action,request.GetProperty("payload"));
                    entry.Live();
                    entry.Reply(id,result);
                    if(binding.Mode=="check" && action=="preflight")return true;
                    if(action=="finish" && entry.index==entry.b.Count && entry.receipts.Count==entry.b.Count)return true;
                }
            }
            catch {return false;}
            finally
            {
                op.Withdraw();
                if(entry!=null)
                {
                    entry.listener.Cancel();
                    entry.pipe?.Dispose();
                    if(entry.pending!=null)
                    {
                        try {entry.pending.GetAwaiter().GetResult().Dispose();} catch {}
                    }
                    entry.listener.Dispose();
                    entry.assertion?.Dispose();
                }
            }
        }
    }
}
