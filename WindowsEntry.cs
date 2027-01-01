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
            PipeStream Writer, EventWaitHandle Ready, Func<bool> Current,
            RegistrationFence Registration=null);
        // Required per endpoint, including a separately observed worker.
        // The authenticated supervisor computes Permits as SHA-256 of the
        // canonical JSON array of lowercase permit SHA-256 values in roster
        // order. Use the latest issue and earliest expiry of those permits.
        // Deadline is the corresponding absolute Environment.TickCount64
        // cutoff anchored at original verification, never extended by a read.
        // The supervisor must serialize every withdrawal and source change
        // against Gate and irreversibly cancel Revoked before exposing it.
        // No endpoint record, deadline or gate is supplied by the worker.
        internal sealed record RegistrationFence(string Seal,string Permits,long Issued,
            long Expires,long Deadline,object Gate,CancellationToken Revoked);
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
        // Supplied only by the authenticated supervisor under exclusive custody.
        // Changes to the original protected records, process or handles must
        // irreversibly cancel this lease before the change is observable. The
        // supervisor serializes withdrawal with physical submission. Restoring
        // bytes never revives a cancelled lease. Normal retirement follows the
        // confirmed terminal receipt. Without this contract run mode is held.
        internal sealed record EnrollmentFence(string Entry,string Plan,string Endpoint,
            string Roster,string Policy,CancellationToken Revoked);
        internal sealed record Binding(string Seal, string Mode, JsonElement Plan,
            JsonElement Preflight, JsonElement Approval, JsonElement References,
            string RegistrationDirectory, Func<bool> Current, Endpoint Initial,
            Supervision Follow, int Count, string Prompt, string McpConfig, int WorkerSession,
            EnrollmentFence Fence=null);
        internal sealed record Custody(SecurityIdentifier Principal, SecurityIdentifier Worker,
            SecurityIdentifier Owner, string KeyName, Func<CngKey,bool> Enrolled,
            Process Node, long NodeCreated, PipeStream Requests, PipeStream Replies,
            Func<bool> Current, ServiceApproval Service);
        // Immutable input from the independently authenticated supervisor.
        // Its protected approval binds the actual SIDs to the three opaque plan
        // identities and the original operator-entry record. Never derive it
        // from a worker, a pipe message or the current process's own identity.
        internal sealed record ServiceApproval(string Name, string Sid, string WorkerSid,
            string OwnerSid, string OperatorPin, string WorkerPin, string OwnerPin,
            string Profile, string Mode, string EntrySeal, string PlanDigest,
            int WorkerSession, int NodeId, long NodeCreated, long Issued, long Expires,
            string OriginalDecision);

        private static bool ServiceIdentity(ServiceApproval p, string account, string userSid,
            bool authenticated, bool impersonating, int session, bool interactive, long now)
        {
            // The token USER must be the virtual account. A group SID on a
            // LocalSystem or interactive token cannot satisfy this comparison.
            return authenticated && !impersonating && !interactive && session==0 &&
                p.Issued>0 && p.Issued<=now && now<p.Expires &&
                !String.IsNullOrWhiteSpace(p.Name) && p.Name.Length<=256 &&
                p.Name==p.Name.Trim() && !p.Name.Any(c=>c=='/' || c=='\\' || Char.IsControl(c)) &&
                String.Equals(account,@"NT SERVICE\"+p.Name,StringComparison.Ordinal) &&
                p.Sid==userSid && userSid!=null &&
                userSid.StartsWith("S-1-5-80-",StringComparison.Ordinal) &&
                userSid.Split('-').Length==9 && p.WorkerSid!=userSid &&
                p.OwnerSid!=userSid && p.OwnerSid!=p.WorkerSid;
        }

        private static void CheckPlanWindow(JsonElement plan,long now)
        {
            long issued=Number(plan,"issued"),expires=Number(plan,"expires");
            Require(issued>0 && issued<=now && now<expires);
        }

        // The supervisor independently pins the original decision and supplies
        // the same opaque approval digest to the restricted worker. Neither
        // endpoint may learn its expected binding from the other pipe end.
        private static string OriginalDecision(Endpoint e) => Hash(Canonical(new object[]{
            "original-session/v1",e.Ticket,e.CreatedUtcTicks.ToString(CultureInfo.InvariantCulture)}));
        internal static string ServiceBinding(ServiceApproval approval) =>
            Hash(Canonical(new object[]{"service-binding/v1",approval}));
        private static string WorkerDecision(string service,string principal,string worker,
            int session,string profile,string seal,string invocation)
        {
            Require(Pin(service) && session>0 && Pin(seal) && Pin(invocation) &&
                !String.IsNullOrEmpty(principal) && !String.IsNullOrEmpty(worker) && principal!=worker &&
                (profile=="claude-enterprise" || profile=="opencode-go"));
            return Hash(Canonical(new object[]{"restricted-invocation/v1",service,
                principal,worker,session,profile,seal,invocation}));
        }
        private static void CheckWorkerDecision(JsonElement row,int session,string decision)
        {
            Require(session>0 && Number(row,"session")==session &&
                Pin(decision) && Text(row,"decision")==decision);
        }
        // The reply commits independently to the pinned service binding.
        // Echoing the decision from the request cannot acknowledge it.
        private static string WorkerAck(string service,string decision) =>
            Hash(Canonical(new[]{"restricted-ack/v1",service,decision}));
        private static void CheckWorkerAck(JsonElement row,string seal,string invocation,
            int session,string service,string decision)
        {
            Fields(row,"seal","invocation","session","decision","ack");
            Require(Text(row,"seal")==seal && Text(row,"invocation")==invocation);
            CheckWorkerDecision(row,session,decision);
            Require(Text(row,"ack")==WorkerAck(service,decision));
        }

        private static bool RegistrationCurrent(RegistrationFence f,string seal,long now,long tick) =>
            f!=null && f.Gate!=null && f.Revoked.CanBeCanceled && !f.Revoked.IsCancellationRequested &&
            f.Seal==seal && Pin(seal) && Pin(f.Permits) && f.Issued>0 && f.Issued<=now &&
            now<f.Expires && tick>=0 && tick<f.Deadline;
        private static object RegistrationProof(RegistrationFence f) =>
            new {seal=f.Seal,permits=f.Permits,issued=f.Issued,expires=f.Expires};

        private static bool Intact(EnrollmentFence f) =>
            f!=null && f.Revoked.CanBeCanceled && !f.Revoked.IsCancellationRequested;
        private static bool FenceCurrent(Binding b) =>
            b.Mode=="check" ? b.Fence==null : b.Mode=="run" && Intact(b.Fence);
        private static void CheckServiceBinding(Binding b,Custody custody)
        {
            var p=custody.Service;
            Require(p!=null && p.Sid==custody.Principal.Value &&
                p.OwnerSid==custody.Owner.Value && p.WorkerSid==custody.Worker.Value &&
                p.NodeId>0 && p.NodeId==custody.Node.Id && p.NodeCreated>0 &&
                p.NodeCreated==custody.NodeCreated);
            CheckServicePlan(b,p);
            Require(FenceCurrent(b));
            if(b.Mode=="run")
            {
                var f=b.Fence;
                Require(f.Entry==b.Seal && f.Plan==p.PlanDigest &&
                    f.Endpoint==Text(b.Initial.Ticket,"seal") && Pin(f.Endpoint) &&
                    Pin(f.Roster) && Pin(f.Policy));
            }
            CheckPlanWindow(b.Plan,Now());
        }

        private static void CheckServicePlan(Binding b,ServiceApproval p)
        {
            Require(Pin(p.EntrySeal) && p.EntrySeal==b.Seal && p.Mode==b.Mode &&
                Pin(p.PlanDigest) && p.PlanDigest==Hash(Canonical(b.Plan)) &&
                (p.Profile=="claude-enterprise" || p.Profile=="opencode-go") &&
                Text(b.Plan,"kind")=="contents" && Text(b.Plan,"profile")==p.Profile &&
                Text(b.Preflight,"profile")==p.Profile && Text(b.Preflight,"actor")==p.OperatorPin &&
                p.WorkerSession==b.WorkerSession);
            var pins=new[]{p.OperatorPin,p.WorkerPin,p.OwnerPin};
            Require(pins.All(Pin) && pins.Distinct(StringComparer.Ordinal).Count()==3);
            foreach(var row in new[]{b.Plan,b.Preflight})
                Require(Text(row,"operator")==p.OperatorPin && Text(row,"worker")==p.WorkerPin &&
                    Text(row,"owner")==p.OwnerPin && Text(row,"audience")=="https://api.github.com");
            foreach(string rule in new[]{"approved","authenticated","machineScoped","isolated",
                "workerDenied","ownerImportOnly","signOnly","protected","scoped","existingAccess"})
                Require(b.Preflight.GetProperty(rule).GetBoolean());
            Require(Text(b.Preflight,"provider")=="Microsoft Software Key Storage Provider");
            var app=b.Plan.GetProperty("github");
            Require(Text(app,"kind")=="installation" && Number(app,"appId")>0 && Number(app,"installationId")>0 &&
                Number(app,"repositoryNumber")>0 && !String.IsNullOrEmpty(Text(app,"repositoryId")));
            if(b.Mode=="check")
                Require(p.OriginalDecision==null && b.WorkerSession==0 && b.Initial==null && b.Follow==null && b.Count==0);
            else
                Require(b.Mode=="run" && b.WorkerSession>0 && b.Initial!=null &&
                    Pin(p.OriginalDecision) && p.OriginalDecision==OriginalDecision(b.Initial) &&
                    b.Initial.Original.SessionId==b.WorkerSession &&
                    Text(b.Approval,"binding")==p.PlanDigest);
        }

        private static bool ServiceCurrent(Custody custody)
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            if(impersonated!=null)return false;
            using var account=WindowsIdentity.GetCurrent();
            using var process=Process.GetCurrentProcess();
            return !custody.Node.HasExited && custody.Node.SessionId==0 &&
                custody.Node.Id!=process.Id && custody.Principal.Equals(account.User) &&
                ServiceIdentity(custody.Service,account.Name,account.User.Value,
                    account.IsAuthenticated,false,process.SessionId,Environment.UserInteractive,Now());
        }

#if FLEET_WIRE_TESTS
        private static void CheckRegistrationExamples()
        {
            using var source=new CancellationTokenSource();
            string seal=new string('a',64);
            var f=new RegistrationFence(seal,new string('b',64),100,110,20,new object(),source.Token);
            Require(RegistrationCurrent(f,seal,100,10) && RegistrationCurrent(f,seal,109,19));
            Require(!RegistrationCurrent(null,seal,100,10) &&
                !RegistrationCurrent(f with {Gate=null},seal,100,10) &&
                !RegistrationCurrent(f with {Revoked=CancellationToken.None},seal,100,10) &&
                !RegistrationCurrent(f,new string('c',64),100,10) &&
                !RegistrationCurrent(f,seal,99,10) && !RegistrationCurrent(f,seal,110,19) &&
                !RegistrationCurrent(f,seal,109,20));
            source.Cancel();
            Require(!RegistrationCurrent(f,seal,100,10));
        }
        private static void CheckFenceExamples()
        {
            CheckRegistrationExamples();
            using var source=new CancellationTokenSource();
            var f=new EnrollmentFence("entry","plan","endpoint","roster","policy",source.Token);
            Require(!Intact(null) && !Intact(f with {Revoked=default}) && Intact(f));
            var original=f with {Roster=f.Roster};
            source.Cancel();
            Require(!Intact(f) && !Intact(original));
        }

        private static void CheckLaneExamples()
        {
            Require(NeedsLane(0,1,false,false) && NeedsLane(0,2,false,false));
            Require(!NeedsLane(0,2,true,false) && !NeedsLane(1,2,false,false));
            Require(NeedsLane(1,2,false,true) && !NeedsLane(1,2,true,true));
            Require(!NeedsLane(1,1,false,false) && !NeedsLane(2,2,false,true));
            bool Matches(bool current=true,bool exited=false,int session=1,
                int pid=20,long created=500) =>
                OriginalProcess(current,exited,session,pid,created,1,20,500);
            Require(Matches() && !Matches(current:false) && !Matches(exited:true) &&
                !Matches(session:2) && !Matches(pid:21) && !Matches(created:501));
        }

        private static void CheckWindowExamples()
        {
            var plan=JsonSerializer.SerializeToElement(new {issued=10,expires=20});
            CheckPlanWindow(plan,10);
            CheckPlanWindow(plan,19);
            foreach(long now in new long[]{9,20,21})
            {
                try { CheckPlanWindow(plan,now); }
                catch(InvalidOperationException) { continue; }
                throw new InvalidOperationException("unexpected plan acceptance");
            }
        }

        private static void CheckFirstReadExamples()
        {
            int reads=0;
            JsonElement ReadOne(){reads++;return default;}
            void Deny(bool impersonating,bool authenticated,bool matches,bool same,bool unrestricted)
            {
                try
                {
                    ReadInvocation(()=>WindowsWorker.CheckIdentity(impersonating,authenticated,
                        matches,same,unrestricted),ReadOne);
                }
                catch(InvalidOperationException){Require(reads==0);return;}
                throw new InvalidOperationException("unexpected first read");
            }
            Deny(true,true,true,false,false);
            Deny(false,false,true,false,false);
            Deny(false,true,false,false,false);
            Deny(false,true,true,true,false);
            Deny(false,true,true,false,true);
            ReadInvocation(()=>WindowsWorker.CheckIdentity(false,true,true,false,false),ReadOne);
            Require(reads==1);
            int guards=0;
            try { ReadInvocation(()=>Require(++guards==1),ReadOne); }
            catch(InvalidOperationException){Require(guards==2 && reads==2);return;}
            throw new InvalidOperationException("withdrawal missed");
        }

        private static void CheckWorkerExamples(ServiceApproval approval)
        {
            const int session=4;
            string seal=new string('a',64),invocation=new string('b',64);
            string service=ServiceBinding(approval);
            string Decision(string binding,int desktop) => WorkerDecision(binding,approval.Sid,
                approval.WorkerSid,desktop,approval.Profile,seal,invocation);
            string decision=Decision(service,session);
            JsonElement Ack(int desktop,string proof) => JsonSerializer.SerializeToElement(
                new {seal,invocation,session=desktop,decision=proof,ack=WorkerAck(service,proof)});
            CheckWorkerAck(Ack(session,decision),seal,invocation,session,service,decision);
            void Reject(JsonElement row)
            {
                try { CheckWorkerAck(row,seal,invocation,session,service,decision); }
                catch(InvalidOperationException) { return; }
                throw new InvalidOperationException("unexpected worker acceptance");
            }
            Reject(Ack(session+1,decision));
            Reject(Ack(session,Decision(service,session+1)));
            Reject(Ack(session,Decision(ServiceBinding(approval with {Name="Changed"}),session)));
            Reject(Ack(session,Decision(ServiceBinding(approval with {OriginalDecision=seal}),session)));
            Reject(JsonSerializer.SerializeToElement(new {seal,invocation}));
            Reject(JsonSerializer.SerializeToElement(new {seal,invocation=seal,session,decision,ack=WorkerAck(service,decision)}));
            Reject(JsonSerializer.SerializeToElement(new {seal,invocation,session,decision,ack=decision}));
            Reject(JsonSerializer.SerializeToElement(new {seal,invocation,session,decision,ack=WorkerAck(seal,decision)}));
            var mismatch=Ack(session+1,decision);
            try { CheckWorkerDecision(mismatch,session,decision); }
            catch(InvalidOperationException) { return; }
            throw new InvalidOperationException("unexpected worker session");
        }

        // Synthetic strings only. This test never queries the current identity.
        internal static void CheckServiceExamples()
        {
            CheckWindowExamples();
            CheckLaneExamples();
            CheckFenceExamples();
            const string sid="S-1-5-80-1-2-3-4-5",account=@"NT SERVICE\Fixture";
            foreach(string profile in new[]{"claude-enterprise","opencode-go"})
            {
                var p=new ServiceApproval("Fixture",sid,"worker","owner","a","b","c",
                    profile,"run","entry","plan",4,7,8,10,20,new string('e',64));
                CheckFirstReadExamples();
                CheckWorkerExamples(p);
                bool Match(ServiceApproval policy)=>ServiceIdentity(policy,account,sid,true,false,0,false,10);
                Require(Match(p) && !Match(p with {Name="Other"}) && !Match(p with {Name="fixture"}) &&
                    !Match(p with {WorkerSid=sid}) && !Match(p with {OwnerSid="worker"}) &&
                    !Match(p with {OwnerSid=sid}) && !Match(p with {Sid="S-1-5-18"}) &&
                    !ServiceIdentity(p,account,"S-1-5-18",true,false,0,false,10) &&
                    !ServiceIdentity(p,account,sid,false,false,0,false,10) &&
                    !ServiceIdentity(p,account,sid,true,true,0,false,10) &&
                    !ServiceIdentity(p,account,sid,true,false,2,false,10) &&
                    !ServiceIdentity(p,account,sid,true,false,0,true,10) &&
                    !ServiceIdentity(p,account,sid,true,false,0,false,9) &&
                    !ServiceIdentity(p,account,sid,true,false,0,false,20));

                string op=new string('a',64),worker=new string('b',64),owner=new string('c',64);
                const string audience="https://api.github.com";
                var github=new {kind="installation",appId=11,installationId=22,
                    repositoryNumber=33,repositoryId="synthetic"};
                var plan=JsonSerializer.SerializeToElement(new {kind="contents",profile,
                    @operator=op,worker,owner,audience,github});
                var preflight=JsonSerializer.SerializeToElement(new {profile,actor=op,
                    @operator=op,worker,owner,audience,approved=true,authenticated=true,
                    machineScoped=true,isolated=true,workerDenied=true,ownerImportOnly=true,
                    signOnly=true,@protected=true,scoped=true,existingAccess=true,
                    provider="Microsoft Software Key Storage Provider"});
                var check=p with {Mode="check",EntrySeal=new string('d',64),OperatorPin=op,
                    WorkerPin=worker,OwnerPin=owner,PlanDigest=Hash(Canonical(plan)),WorkerSession=0,OriginalDecision=null};
                var b=new Binding(check.EntrySeal,"check",plan,preflight,default,default,
                    null,()=>true,null,null,0,null,null,0);
                CheckServicePlan(b,check);
                void Reject(Binding candidate,ServiceApproval policy)
                {
                    try { CheckServicePlan(candidate,policy); }
                    catch(InvalidOperationException) { return; }
                    throw new InvalidOperationException("unexpected readiness");
                }
                Reject(b,check with {OwnerPin=worker});
                Reject(b,check with {Profile=profile=="opencode-go"?"claude-enterprise":"opencode-go"});
                Reject(b,check with {EntrySeal=op});
                Reject(b,check with {WorkerSession=1});
                Reject(b,check with {OriginalDecision=worker});
                Reject(b with {Mode="run"},check with {Mode="run"});
                var changed=JsonSerializer.SerializeToElement(new {kind="contents",profile,
                    @operator=op,worker,owner,audience,github=new {kind="installation",appId=11,
                    installationId=23,repositoryNumber=34,repositoryId="substitution"}});
                Reject(b with {Plan=changed},check);
            }
        }
#endif
        internal static bool Start(Binding b,Custody custody,CancellationToken stop)
        {
            // The supervisor owns the original Node process and exclusive pipe
            // ends. It independently attests the exact images and association.
            try
            {
                Require(stop.CanBeCanceled && !stop.IsCancellationRequested && ServiceCurrent(custody));
                CheckServiceBinding(b,custody);
                var node=custody.Node;
                bool Current()=>!stop.IsCancellationRequested && custody.Current() && b.Current() &&
                    !node.HasExited && node.StartTime.ToUniversalTime().Ticks==custody.NodeCreated &&
                    custody.Requests.IsConnected && custody.Replies.IsConnected &&
                    ServiceCurrent(custody) && !stop.IsCancellationRequested && FenceCurrent(b);
                Require(Current() && stop.CanBeCanceled && !ReferenceEquals(custody.Requests,custody.Replies));
                var app=b.Plan.GetProperty("github");
                var signer=new WindowsSigner(custody.Principal,custody.Worker,custody.Owner,
                    custody.KeyName,Text(b.Plan,"key"),Number(app,"appId"),Current,custody.Enrolled);
                var op=new WindowsOperator(signer,custody.Principal,custody.Worker,
                    Number(app,"installationId"),Number(app,"repositoryNumber"),Text(app,"repositoryId"),
                    "contents",Current);
                return Run(op,b with {Current=Current},custody.Service,custody.Requests,custody.Replies,stop);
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
                !o.Client.HasExited && o.Client.Id==launchPid && o.Client.SessionId==b.WorkerSession &&
                o.Client.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture)==launchCreated);
            var t=o.Attached.Ticket;
            Require(Text(t,"mode")=="attached" && Text(t,"seal")!=launchSeal &&
                Text(t,"incarnation")!=Text(original.Ticket,"incarnation") &&
                !ReferenceEquals(o.Attached.Original,original.Original) &&
                !ReferenceEquals(o.Attached.Original,o.Client) &&
                o.Attached.Original.SessionId==b.WorkerSession &&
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
        private readonly ServiceApproval service;
        private string workerDecision;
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

        private WindowsEntry(WindowsOperator op, Binding b, ServiceApproval service, Stream input, Stream output,
            CancellationToken stop)
        {
            Require(stop.CanBeCanceled && input.CanRead && !input.CanWrite &&
                output.CanWrite && !output.CanRead && !ReferenceEquals(input,output));
            this.op = op;
            this.service=service;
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
        // The first endpoint is required even before enrollment. Once its
        // terminal receipt is confirmed, disposal and waiting for a successor
        // do not depend on the retired process remaining alive.
        private static bool NeedsLane(int index,int count,bool confirmed,bool attached) =>
            index<count && !confirmed && (index==0 || attached);
        private static bool OriginalProcess(bool current,bool exited,int session,int pid,long created,
            int expectedSession,long expectedPid,long expectedCreated) =>
            current && !exited && expectedSession>0 && session==expectedSession &&
            pid>0 && pid==expectedPid && created>0 && created==expectedCreated;

        private void Live()
        {
            stop.ThrowIfCancellationRequested();
            var app=b.Plan.GetProperty("github");
            op.CheckContents(Number(app,"installationId"),Number(app,"repositoryNumber"),Text(app,"repositoryId"));
            bool needsLane=NeedsLane(index,b.Count,terminal!=null,observed!=null);
            if(needsLane) CheckLane();
            Require(b.Current() && (b.Follow==null || b.Follow.Clear));
            stop.ThrowIfCancellationRequested();
            long now = Now();
            Require(now>=last && service.Issued<=now && now<service.Expires);
            if(needsLane) Require(now<Number(Lane.Ticket,"expires"));
            last=now;
            Require(now >= Number(b.Preflight,"issued") && now < Number(b.Preflight,"expires"));
            CheckPlanWindow(b.Plan,now);
            if (b.Mode == "check") return;
            Require(b.Approval.GetProperty("current").GetBoolean() &&
                now >= Number(b.Approval,"issued") && now < Number(b.Approval,"expires"));
            if (installation != null) Require(now < until);
            Require(FenceCurrent(b));
            if(needsLane && !registered)
                Require(RegistrationCurrent(Lane.Registration,Text(Lane.Ticket,"seal"),now,Environment.TickCount64));
        }
        private void CheckLane()
        {
            var e = Lane;
            if(observed!=null)
                Require(observed.Current() && !observed.Client.HasExited && observed.Client.Id==launchPid &&
                    observed.Client.SessionId==b.WorkerSession &&
                    observed.Client.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture)==launchCreated);
            Require(OriginalProcess(e.Current(),e.Original.HasExited,e.Original.SessionId,
                e.Original.Id,e.Original.StartTime.ToUniversalTime().Ticks,
                b.WorkerSession,Number(e.Ticket,"pid"),e.CreatedUtcTicks) &&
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
            if(domain=="peer")Live();
            f.Write(Encoding.ASCII.GetBytes(receipt+"\n"));
            if(domain=="peer")Live();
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
            CheckServiceExamples();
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
        private bool Confirm(long id,bool registering=false)
        {
            Live();
            bool compared=false,refreshed=false;
            Send(output,new {id,state="guard",value=(object)null});
            for(int i=0;i<512;i++)
            {
                var nested = Receive();
                var action = Text(nested,"action");
                long n = Number(nested,"id");
                if(action == "confirm")
                {
                    Require(n == id && nested.GetProperty("payload").GetBoolean() && (committed || compared) &&
                        (!registering || (refreshed && (index!=0 || compared))));
                    if(connected && terminal==null)
                        Require(op.VerifyPeer(pipe,Lane.Original,Lane.CreatedUtcTicks));
                    Live();
                    return true;
                }
                Require(n == ++serial && serial<=1000000);
                Reply(n,Inspect(action,nested.GetProperty("payload")));
                if(action=="custody")compared=true;
                if(action=="registration")refreshed=true;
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
                case "custody":
                {
                    Require(b.Mode=="run" && index==0 && terminal==null && FenceCurrent(b));
                    Fields(p,"binding","roster","policy","seal","refs");
                    var f=b.Fence;
                    Require(Text(p,"binding")==f.Plan && Text(p,"seal")==f.Endpoint &&
                        Text(p,"policy")==f.Policy && Text(p,"roster")==f.Roster);
                    var refs=p.GetProperty("refs");
                    Require(refs.GetArrayLength() is >=1 and <=64);
                    int matches=0;
                    foreach(var row in refs.EnumerateArray())
                    {
                        Fields(row,"ledger","journal","repository");
                        Require(Text(row,"repository")==Text(b.Plan.GetProperty("github"),"repositoryId"));
                        if(Text(row,"ledger")==Text(b.References,"ledger") &&
                            Text(row,"journal")==Text(b.References,"journal") &&
                            Text(row,"repository")==Text(b.References,"repository"))matches++;
                    }
                    Require(matches==1 && Intact(f));
                    return Hash(Canonical(p));
                }
                case "registration":
                    Require(b.Mode=="run" && !registered && NeedsLane(index,b.Count,terminal!=null,observed!=null) &&
                        p.GetString()==Text(Lane.Ticket,"seal"));
                    return RegistrationProof(Lane.Registration);
                case "endpoint":
                    Require(b.Mode=="run" && (committed || index==0) &&
                        NeedsLane(index,b.Count,terminal!=null,observed!=null) &&
                        p.GetString()==Text(b.Approval,"binding"));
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
                "endpoint" or "peer" or "console" or "worker" or "custody" or "registration") return Inspect(action,p);
            Require(b.Mode=="run");
            var app=b.Plan.GetProperty("github");
            string binding=Text(b.Approval,"binding");
            switch(action)
            {
                case "reserve":
                    Enrollment(p);
                    Require(!reserved && Confirm(id));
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
                    Require(installation!=null && !committed && Confirm(id));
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
                    Live();
                    Fields(p,"ticket","registration");
                    var t=Lane.Ticket;
                    var requested=p.GetProperty("ticket");
                    foreach(var key in new[]{"mode","seal","endpoint","incarnation"})
                        Require(Text(requested,key)==Text(t,key));
                    foreach(var key in new[]{"pid","parent","expires"})Require(Number(requested,key)==Number(t,key));
                    var fence=Lane.Registration;
                    string proof=Canonical(RegistrationProof(fence));
                    Require(Canonical(p.GetProperty("registration"))==proof && Confirm(id,true));
                    // Never wait behind a revocation or hold the supervisor
                    // gate during the nested Node confirmation exchange.
                    Require(!Monitor.IsEntered(fence.Gate) && Monitor.TryEnter(fence.Gate));
                    try
                    {
                        Live();
                        string seal=Text(t,"seal"),incarnation=Text(t,"incarnation");
                        foreach(var key in new[]{seal,incarnation,Text(t,"endpoint")})
                            Retain("peer",key,binding);
                        Live();
                        registered=true;
                        return new {seal,incarnation,registration=Hash(proof),
                            created=Lane.CreatedUtcTicks.ToString(CultureInfo.InvariantCulture),retained=true};
                    }
                    finally { Monitor.Exit(fence.Gate); }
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
                Require(service.OriginalDecision==OriginalDecision(e));
                int session=b.WorkerSession;
                string binding=ServiceBinding(service);
                string decision=WorkerDecision(binding,service.Sid,service.WorkerSid,
                    session,service.Profile,seal,invocation);
                Send(e.Restricted,new {action="invocation",seal,session,decision,payload=p});
                var receipt=Read(e.Restricted);
                CheckWorkerAck(receipt,seal,invocation,session,binding,decision);
                Live();
                workerDecision=decision;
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
                    Require(Pin(workerDecision));
                    Send(e.Restricted,new {action="skip",seal,invocation,decision=workerDecision,challenge});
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
                    Require(Pin(workerDecision));
                    Send(e.Restricted,new {action="open",seal,invocation,decision=workerDecision,payload=p});
                    var challenge=Read(e.Restricted);
                    Fields(challenge,"seal","invocation","decision","action");
                    Require(Text(challenge,"seal")==seal && Text(challenge,"invocation")==invocation &&
                        Text(challenge,"decision")==workerDecision && Text(challenge,"action")=="confirm");
                    Require(Confirm(id));
                    Send(e.Restricted,new {seal,invocation,decision=workerDecision,confirmed=true});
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
            string McpConfig, string Seal, int Session, string ServiceBinding, Func<bool> Current);
        internal sealed record WorkerOutcome(string State, Process Client, string Receipt);
        private static JsonElement ReadInvocation(Action demand,Func<JsonElement> read)
        {
            demand();
            var message=read();
            demand(); // The first read may have blocked across revocation.
            return message;
        }
        internal static WorkerOutcome StartWorker(WorkerPolicy policy,PipeStream slot)
        {
            void Demand()=>WindowsWorker.DemandWorker(policy.Worker,policy.Principal,
                policy.Session,policy.Current);
            Require(Pin(policy.Seal) && Pin(policy.ServiceBinding) && slot.IsConnected);
            var message=ReadInvocation(Demand,()=>Read(slot));
            Fields(message,"action","seal","session","decision","payload");
            Require(Text(message,"action")=="invocation" && Text(message,"seal")==policy.Seal);
            var p=message.GetProperty("payload");
            Require(Text(p,"seal")==policy.Seal);
            var args=Invocation(p,policy.Profile,policy.Prompt,policy.McpConfig);
            string invocation=Hash(Canonical(p));
            int session=policy.Session;
            string decision=WorkerDecision(policy.ServiceBinding,policy.Principal.Value,policy.Worker.Value,
                session,policy.Profile,policy.Seal,invocation);
            CheckWorkerDecision(message,session,decision);
            var worker=new WindowsWorker(policy.Worker,policy.Principal,policy.Profile,policy.Image,
                policy.Digest,policy.Directory,policy.Prompt,args,policy.Session,policy.Current);
            Demand();
            Send(slot,new {seal=policy.Seal,invocation,session,decision,ack=WorkerAck(policy.ServiceBinding,decision)});
            return RunWorker(worker,slot,policy.Seal,invocation,decision,policy.Current);
        }
        private static WorkerOutcome RunWorker(WindowsWorker worker,PipeStream slot,string seal,string invocation,string decision,Func<bool> current)
        {
            Require(Pin(seal) && slot.IsConnected && current());
            var request=Read(slot);
            Require(Text(request,"seal")==seal && Text(request,"decision")==decision && current());
            if(Text(request,"action")=="skip")
            {
                Fields(request,"action","seal","invocation","decision","challenge");
                string challenge=Text(request,"challenge");
                Require(Text(request,"invocation")==invocation && Pin(challenge) && current());
                string skipReceipt=Hash(Canonical(new[]{"no-launch/v1",seal,invocation,challenge}));
                Send(slot,new {seal,invocation,state="skipped",receipt=skipReceipt});
                return new WorkerOutcome("skipped",null,skipReceipt);
            }
            Fields(request,"action","seal","invocation","decision","payload");
            Require(Text(request,"action")=="open" && Text(request,"invocation")==invocation && current());
            var p=request.GetProperty("payload");
            Fields(p,"image","args","cwd");
            var child=worker.Open(Text(p,"image"),
                p.GetProperty("args").EnumerateArray().Select(x=>x.GetString()).ToArray(),Text(p,"cwd"),()=>{
                    Require(current());
                    Send(slot,new {seal,invocation,decision,action="confirm"});
                    var reply=Read(slot);
                    Fields(reply,"seal","invocation","decision","confirmed");
                    return Text(reply,"seal")==seal && Text(reply,"invocation")==invocation &&
                        Text(reply,"decision")==decision && reply.GetProperty("confirmed").GetBoolean() && current();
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
        private static bool Run(WindowsOperator op,Binding binding,ServiceApproval service,Stream requests,
            Stream replies,CancellationToken stop)
        {
            WindowsEntry entry=null;
            try
            {
                entry=new WindowsEntry(op,binding,service,requests,replies,stop);
                while(true)
                {
                    var request=entry.Receive();
                    long id=Number(request,"id");
                    Require(id==++entry.serial && id<=1000000);
                    string action=Text(request,"action");
                    object result=entry.Invoke(id,action,request.GetProperty("payload"));
                    entry.Live();
                    entry.Reply(id,result);
                    if(binding.Mode=="check" && action=="preflight"){entry.Live();return true;}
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
