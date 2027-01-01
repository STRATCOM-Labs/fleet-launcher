// Caller for the existing protected operator and restricted worker handoff.
// No endpoint creation, process discovery, identity issuance or transport here.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using E = Fleet.Operator.WindowsEntry;

namespace Fleet.Operator
{
    internal sealed class WindowsSupervisor
    {
        // Supplied by the independent custodian of the ORIGINAL handles. Current
        // authenticates the whole link against the native session, worker image,
        // service parent and visible console. PID equality alone is insufficient.
        // Changes must cancel Revoked under the existing submission fence.
        internal sealed record Stamp(int Pid,long Created,int Session);
        internal sealed record Link(string Profile,string Entry,string SessionPin,
            string Startup,string Invocation,string Started,string Endpoint,string Incarnation,
            Stamp Worker,Stamp Client,int Parent,Stamp Service,long Issued,long Expires,
            long Deadline,CancellationToken Revoked);
        internal sealed record Association(Link Proof,Process Client,Process Shared,Func<Link,bool> Current);

        // Authoritative projection from protected session custody, independent
        // of the observed link. Read again for the same endpoint through finish.
        // Lane, Owner and Approval come from the original authenticated
        // native admission, never from either attempt projection.
        internal sealed record Original(string Profile,string Entry,string SessionPin,
            string Startup,string Invocation,string Started,string Endpoint,string Incarnation,
            Stamp Worker,Stamp Client,int Parent,Stamp Service,string Lane,string Owner,string Approval);
        internal sealed record Step(string Head,string Previous,string Receipt,string Result,string Correlation);
        internal sealed record Attempt(string Session,string Lane,string Owner,string Approval,
            string Id,long Revision,string Task,string Scope,string Queue,string Operation,string Binding,
            string Intent,Step Pickup,Step Complete);
        // Complete denotes the entire ordered original operation set for this
        // run, including an independently verified empty set when applicable.
        // No unresolved operation can be omitted from this read-only projection.
        internal sealed record Journal(string Entry,string Binding,string Endpoint,string Session,
            bool Complete,Attempt[] Attempts);
        internal sealed record End(string Seal,string Receipt,bool Acknowledged);
        internal sealed record Completion(string Entry,string Binding,bool NodeAccepted,End[] Ends,
            string Final,Attempt[] Attempts);

        // These are mandatory capabilities of the existing trusted custodian.
        // Never derive Approved or Retained from Collect, worker input, or PID.
        // All reads are bounded by the same irreversible withdrawal guarantee.
        internal sealed record Evidence(Func<string,CancellationToken,Original> Approved,
            Func<CancellationToken,Journal> Retained,Func<CancellationToken,Completion> Collect,
            Func<bool> Current,long Issued,long Expires,long Deadline,CancellationToken Revoked);
#if FLEET_WIRE_TESTS
        internal sealed record Inert(Func<E.Binding,CancellationToken,bool> Start,Func<long> Clock,
            Func<long> Tick,Func<E.Endpoint,Stamp> Worker,Func<Stamp> Client,Func<Stamp> Shared,
            Func<E.Endpoint,bool> Ready,Func<string,string,string> Decision);
        private readonly Inert inert;
#endif
        private static bool Pin(string value) => value is {Length:64} &&
            value.Any(c=>c!='0') && value.All(c=>"0123456789abcdef".Contains(c));
        private static string Digest(object value) =>
            Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value))).ToLowerInvariant();
        private static string Text(JsonElement row,string name) => row.GetProperty(name).GetString();
        private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        internal static bool Permitted(E.RegistrationFence f,string seal,long now,long tick) =>
            f!=null && Pin(seal) && f.Seal==seal && Pin(f.Permits) && f.Gate!=null &&
            f.Issued>0 && f.Issued<=now && now<f.Expires && tick>=0 && tick<f.Deadline &&
            f.Revoked.CanBeCanceled && !f.Revoked.IsCancellationRequested;

        private static bool Matches(Link l,Original approved,string profile,string entry,string endpoint,string incarnation,
            int session,Stamp worker,Stamp client,int parent,Stamp service,long now,long tick)
        {
            if(l==null || approved==null || approved.Profile!=l.Profile || approved.Entry!=l.Entry ||
                approved.SessionPin!=l.SessionPin || approved.Startup!=l.Startup ||
                approved.Invocation!=l.Invocation || approved.Started!=l.Started ||
                approved.Endpoint!=l.Endpoint || approved.Incarnation!=l.Incarnation ||
                approved.Worker!=l.Worker || approved.Client!=l.Client || approved.Parent!=l.Parent ||
                approved.Service!=l.Service || l.Profile!=profile || profile is not ("opencode-go" or "claude-enterprise") ||
                l.Entry!=entry || l.Endpoint!=endpoint || l.Incarnation!=incarnation ||
                !new[]{entry,endpoint,incarnation,l.SessionPin,l.Startup,l.Invocation,l.Started}.All(Pin) ||
                l.Startup==endpoint || session<=0 || worker==null || client==null ||
                l.Worker!=worker || l.Client!=client || l.Parent!=parent || l.Service!=service ||
                worker.Session!=session || client.Session!=session ||
                worker.Pid<=0 || client.Pid<=0 || worker.Pid==client.Pid ||
                client.Created<=0 || worker.Created<client.Created ||
                l.Issued<=0 || now<l.Issued || now>=l.Expires || tick<0 || tick>=l.Deadline ||
                !l.Revoked.CanBeCanceled || l.Revoked.IsCancellationRequested)return false;
            if(service==null)
            {
                if(parent!=client.Pid)return false;
            }
            else if(profile!="opencode-go" || parent!=service.Pid || parent<=0 ||
                parent==worker.Pid || parent==client.Pid || service.Session!=session ||
                service.Created<=0 || service.Created>worker.Created)return false;
            return l.Started==Digest(new object[]{"worker-start/v1",l.Startup,l.Invocation,
                client.Pid,client.Created.ToString(CultureInfo.InvariantCulture)});
        }

        private static bool StepMatches(Attempt task,Step step,string stage,string previous,string profile)
        {
            if(step==null || step.Previous!=previous || !Pin(step.Receipt) || !Pin(step.Correlation) ||
                step.Head is not {Length:40} || !step.Head.Any(c=>c!='0') ||
                !step.Head.All(c=>"0123456789abcdef".Contains(c)) ||
                (stage=="pickup" ? step.Result!=null : !Pin(step.Result)))return false;
            // Keep the exact nativeEvidenceDigest domain and ordering of authority.mjs.
            return step.Correlation==Digest(new object[]{"native-evidence/v1",profile,task.Lane,
                task.Owner,task.Session,task.Approval,task.Operation,stage,step.Head,task.Binding,
                previous,step.Receipt,step.Result});
        }

        private static bool AllowedLane(string lane)
        {
            // Same ASCII label and Windows device exclusions as operator-authority.mjs.
            if(lane is not {Length:>=1 and <=31} || lane[0]<'a' || lane[0]>'z' ||
                !lane.All(c=>c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-') ||
                lane is "b" or "g" or "con" or "prn" or "aux" or "nul")return false;
            return !(lane.Length==4 && lane[3] is >= '0' and <= '9' && lane[..3] is ("com" or "lpt"));
        }

        private static bool Authorized(Original original) =>
            original!=null && AllowedLane(original.Lane) && Pin(original.SessionPin) &&
            Pin(original.Owner) && Pin(original.Approval) && original.Owner!=original.Approval &&
            original.SessionPin!=original.Owner && original.SessionPin!=original.Approval;

        private bool AttemptsMatch(Attempt[] observed,Journal ledger)
        {
            if(!Authorized(approved) || ledger==null || !ledger.Complete || ledger.Attempts==null || observed==null ||
                ledger.Entry!=binding.Seal || ledger.Binding!=custody.Service.PlanDigest ||
                ledger.Endpoint!=approved?.Endpoint || ledger.Session!=approved?.SessionPin ||
                ledger.Attempts.Length!=observed.Length)return false;
            var retained=ledger.Attempts.ToArray();
            var unique=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
            for(int i=0;i<observed.Length;i++)
            {
                var t=observed[i];
                if(t==null || t!=retained[i] || t.Session!=approved.SessionPin ||
                    t.Lane!=approved.Lane || t.Owner!=approved.Owner || t.Approval!=approved.Approval ||
                    t.Revision<=0 || t.Revision>9007199254740991 ||
                    !StepMatches(t,t.Pickup,"pickup",t.Intent,custody.Service.Profile) ||
                    !StepMatches(t,t.Complete,"complete",t.Pickup.Receipt,custody.Service.Profile))return false;
                string[] pins={t.Owner,t.Session,t.Approval,t.Id,t.Task,t.Scope,t.Queue,t.Operation,t.Binding,
                    t.Intent,t.Pickup.Receipt,t.Complete.Receipt,t.Complete.Result};
                if(!pins.All(Pin) || pins.Distinct().Count()!=pins.Length ||
                    !new[]{t.Id,t.Operation,t.Binding,t.Task,t.Intent,t.Pickup.Receipt,t.Complete.Receipt,t.Complete.Result}
                        .All(unique.Add))return false;
            }
            return true;
        }

        // Only read the exact write-once names created by WindowsEntry.Retain.
        // The independently approved directory remains under exclusive custody.
        private string Decision(string domain,string key)
        {
            if(!Pin(key) || !Current())throw new InvalidOperationException("held");
#if FLEET_WIRE_TESTS
            if(inert!=null)return inert.Decision(domain,key);
#endif
            string root=binding.RegistrationDirectory;
            if(!Path.IsPathFullyQualified(root) || Path.GetFullPath(root)!=root)
                throw new InvalidOperationException("held");
            for(var d=new DirectoryInfo(root);d!=null;d=d.Parent)
                if(!d.Exists || (d.Attributes & FileAttributes.ReparsePoint)!=0)
                    throw new InvalidOperationException("held");
            string path=Path.Combine(root,domain+"-"+key+".decision");
            if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("held");
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length!=65)throw new InvalidOperationException("held");
            Span<byte> data=stackalloc byte[65];
            file.ReadExactly(data);
            string value=System.Text.Encoding.ASCII.GetString(data[..64]);
            if(data[64]!=10 || file.ReadByte()!=-1 || !Pin(value))throw new InvalidOperationException("held");
            return value;
        }

        // Memory-only single-call guard. All permanent decisions (including
        // ambiguous writes) stay in WindowsEntry and the existing journal.
        private sealed class Sequence
        {
            private readonly string entry,binding,first;
            private readonly int count;
            private string second;
            private bool begun,ended,disputed;
            private readonly object gate=new();
            internal Sequence(string entry,string binding,string first,int count)
            {
                this.entry=entry; this.binding=binding; this.first=first; this.count=count;
            }
            internal bool Clear {get {lock(gate)return begun && !ended && !disputed;}}
            internal void Dispute(){lock(gate)disputed=true;}
            internal bool Begin()
            {
                lock(gate)
                {
                    if(!begun && !disputed && !ended && (count is 1 or 2) &&
                        Pin(entry) && Pin(binding) && Pin(first))return begun=true;
                    disputed=true;
                    return false;
                }
            }
            internal bool Add(string seal)
            {
                lock(gate)
                {
                    if(Clear && count==2 && second==null && Pin(seal) && seal!=first)
                    {
                        second=seal;
                        return true;
                    }
                    disputed=true;
                    return false;
                }
            }
            internal bool Finish()
            {
                lock(gate)
                {
                    if(!Clear)return false;
                    ended=true;
                    return true;
                }
            }
            internal bool Validate(Completion proof)
            {
                lock(gate)
                {
                    if(!Clear)return false;
                    if(proof==null || !proof.NodeAccepted || proof.Entry!=entry || proof.Binding!=binding ||
                        proof.Ends==null || proof.Ends.Length!=count)return false;
                    var ends=proof.Ends.ToArray();
                    for(int i=0;i<count;i++)
                    {
                        var e=ends[i];
                        if(e==null || !e.Acknowledged || !Pin(e.Seal) ||
                            e.Seal!=(i==0?first:second) || !Pin(e.Receipt))return false;
                    }
                    var receipts=ends.Select(x=>x.Receipt).ToArray();
                    return receipts.Distinct().Count()==count && proof.Final==Digest(new {binding,receipts});
                }
            }
        }

        private readonly E.Binding binding;
        private readonly E.Custody custody;
        private readonly Association existing;
        private readonly Evidence evidence;
        private readonly CancellationTokenSource stop;
        private readonly Sequence sequence;
        private readonly CancellationTokenRegistration interrupt;
        private CancellationTokenRegistration lost;
        private Original approved;
        private Association linked;
        private E.Endpoint attached;
        private Func<bool> observationCurrent;
        private int entered;
        private readonly object clockGate=new();
        private long lastTime,lastTick;

        // The supervisor retains all original handles, exclusions and bounded
        // physical cancellation through terminal collection. Revocation must
        // precede any change to the independently pinned evidence.
        internal WindowsSupervisor(E.Binding b,E.Custody c,Association existing,
            Evidence evidence,CancellationToken withdrawal,Action interruptReads
#if FLEET_WIRE_TESTS
            ,Inert inert=null
#endif
            )
        {
            if(!withdrawal.CanBeCanceled || withdrawal.IsCancellationRequested || interruptReads==null ||
                b?.Mode!="run" || c?.Service==null || b.Fence==null || !b.Fence.Revoked.CanBeCanceled ||
                b.Fence.Revoked.IsCancellationRequested || evidence?.Collect==null ||
                evidence.Approved==null || evidence.Retained==null || evidence.Current==null ||
                !evidence.Revoked.CanBeCanceled || evidence.Revoked.IsCancellationRequested)
                throw new InvalidOperationException("held");
#if FLEET_WIRE_TESTS
            this.inert=inert;
#endif
            binding=b; custody=c; this.existing=existing; this.evidence=evidence;
            sequence=new Sequence(b.Seal,c.Service.PlanDigest,Text(b.Initial.Ticket,"seal"),b.Count);
            stop=CancellationTokenSource.CreateLinkedTokenSource(withdrawal,b.Fence.Revoked,evidence.Revoked);
            interrupt=stop.Token.Register(interruptReads);
        }

        private bool Held()
        {
            sequence.Dispute();
            try {stop.Cancel();} catch { }
            return false;
        }
        private bool Current() => sequence.Clear && !stop.IsCancellationRequested;
        private static Stamp Read(Process p)
        {
            if(p==null || p.HasExited)throw new InvalidOperationException("held");
            var result=new Stamp(p.Id,p.StartTime.ToUniversalTime().Ticks,p.SessionId);
            if(p.HasExited)throw new InvalidOperationException("held");
            return result;
        }
        private Stamp Worker(E.Endpoint e)
        {
#if FLEET_WIRE_TESTS
            if(inert!=null)return inert.Worker(e);
#endif
            return Read(e.Original);
        }
        private Stamp Client(Association a)
        {
#if FLEET_WIRE_TESTS
            if(inert!=null)return inert.Client();
#endif
            return Read(a.Client);
        }
        private Stamp Shared(Association a)
        {
#if FLEET_WIRE_TESTS
            if(inert!=null)return inert.Shared();
#endif
            return a.Shared==null?null:Read(a.Shared);
        }
        private bool Ready(E.Endpoint e)
        {
#if FLEET_WIRE_TESTS
            if(inert!=null)return inert.Ready(e);
#endif
            return e.Ready!=null && !e.Ready.SafeWaitHandle.IsClosed && !e.Ready.SafeWaitHandle.IsInvalid;
        }
        private (long wall,long tick) Sample()
        {
            lock(clockGate)
            {
                long wall,tick;
#if FLEET_WIRE_TESTS
                if(inert!=null){wall=inert.Clock(); tick=inert.Tick();}
                else
#endif
                {wall=Now(); tick=Environment.TickCount64;}
                if(wall<lastTime || tick<lastTick)throw new InvalidOperationException("held");
                lastTime=wall; lastTick=tick;
                return (wall,tick);
            }
        }

        private bool Windows(long now,long tick)
        {
            bool Live(long issued,long expires)=>issued>0 && issued<=now && now<expires;
            bool Active(JsonElement x)=>Live(x.GetProperty("issued").GetInt64(),x.GetProperty("expires").GetInt64());
            return Live(evidence.Issued,evidence.Expires) && tick<evidence.Deadline &&
                Live(custody.Service.Issued,custody.Service.Expires) && Active(binding.Plan) &&
                Active(binding.Preflight) && Active(binding.Approval) && !evidence.Revoked.IsCancellationRequested &&
                !binding.Fence.Revoked.IsCancellationRequested && Current();
        }
        private static bool Window(E.Endpoint e,long now,long tick) =>
            now<e.Ticket.GetProperty("expires").GetInt64() &&
            Permitted(e.Registration,Text(e.Ticket,"seal"),now,tick);

        private bool Related(E.Endpoint e,Association a)
        {
            if(!Current() || a==null || a.Proof==null || !a.Current(a.Proof) || approved==null ||
                !ReferenceEquals(e,attached) || !ReferenceEquals(a,linked) ||
                evidence.Approved(approved.Endpoint,stop.Token)!=approved || !evidence.Current())return false;
            var t=e.Ticket;
            var worker=Worker(e);
            var client=Client(a);
            var shared=Shared(a);
            var (now,tick)=Sample();
            return worker.Created==e.CreatedUtcTicks && worker.Pid==t.GetProperty("pid").GetInt32() &&
                Text(t,"mode")=="attached" && Matches(a.Proof,approved,custody.Service.Profile,binding.Seal,
                    Text(t,"seal"),Text(t,"incarnation"),binding.WorkerSession,worker,client,
                    t.GetProperty("parent").GetInt32(),shared,now,tick) && Windows(now,tick);
        }
        private bool Bind(E.Endpoint e,Association a,Func<bool> observed)
        {
            if(!Current() || a?.Proof==null || linked!=null)return false;
            var original=evidence.Approved(Text(e.Ticket,"seal"),stop.Token);
            if(!Authorized(original) || !a.Proof.Revoked.CanBeCanceled)return false;
            approved=original; linked=a; attached=e; observationCurrent=observed;
            lost=a.Proof.Revoked.Register(()=>Held());
            return Related(e,a);
        }
        private bool Admission(E.Endpoint e)
        {
            if(!Current() || !Ready(e) || !e.Current() || !evidence.Current())return false;
            var worker=Worker(e);
            var (now,tick)=Sample();
            return worker.Created==e.CreatedUtcTicks && worker.Session==binding.WorkerSession &&
                worker.Pid==e.Ticket.GetProperty("pid").GetInt32() && Window(e,now,tick) && Windows(now,tick);
        }

        internal bool Observe(E.Observed observed,Association association)
        {
            try
            {
                var a=association;
                var e=observed.Attached;
                var initial=binding.Initial;
                if(!Current() || binding.Count!=2 || binding.Follow==null ||
                    !sequence.Add(Text(e.Ticket,"seal")) || !ReferenceEquals(observed.Client,a.Client) ||
                    observed.LaunchSeal!=Text(initial.Ticket,"seal") || observed.LaunchSeal!=a.Proof.Startup ||
                    observed.Invocation!=a.Proof.Invocation || observed.ServiceBound!=(Shared(a)!=null) ||
                    !Admission(e) || !Bind(e,a,observed.Current))return Held();
                bool Live()=>observed.Current() && Related(e,a);
                if(!Current() || !binding.Follow.Observe(observed with {Current=Live}) || !Current())
                    return Held();
                return true;
            }
            catch {return Held();}
        }

        private bool Start(E.Binding b)
        {
#if FLEET_WIRE_TESTS
            if(inert!=null)return inert.Start(b,stop.Token);
#endif
            return E.Start(b,custody,stop.Token);
        }

        // Do not infer completion from stream disposal or a recomputed final
        // digest. Compare against the actual immutable terminal and finish rows.
        private bool LaunchRetained() =>
            approved.Invocation==Decision("invocation",approved.Startup) &&
            approved.Started==Decision("worker-started",approved.Startup);

        private bool Confirm()
        {
            // The active permit must interrupt a pending independent read.
            // A retired cold endpoint is not reused as the attached permit.
            var permit=(attached??binding.Initial).Registration;
            using var interruptPermit=permit.Revoked.Register(()=>Held());
            if(!Continuing())return false;
            var response=evidence.Collect(stop.Token);
            if(response?.Ends==null || response.Ends.Length!=binding.Count ||
                response.Attempts==null || response.Attempts.Length>64 || !response.NodeAccepted)return false;
            var proof=response with {Ends=response.Ends.ToArray(),Attempts=response.Attempts.ToArray()};
            if(!sequence.Validate(proof) || !Continuing())return false;
            for(int i=0;i<proof.Ends.Length;i++)
            {
                var e=proof.Ends[i];
                string seal=Text((i==0?binding.Initial:attached).Ticket,"seal");
                if(e==null || e.Seal!=seal || !e.Acknowledged || e.Receipt!=Decision("terminal",seal))
                    return false;
            }
            if(proof.Final!=Decision("finished",custody.Service.PlanDigest) || !Continuing())return false;
            if(approved!=null)
            {
                if(!LaunchRetained() || !Continuing())return false;
                var journal=evidence.Retained(stop.Token);
                if(!AttemptsMatch(proof.Attempts,journal))return false;
            }
            else if(binding.Count!=1 || Text(binding.Initial.Ticket,"mode")!="startup" ||
                proof.Attempts.Length!=0)return false;
            return Continuing() && sequence.Finish() && !stop.IsCancellationRequested;
        }

        private bool Continuing()
        {
            if(!Current() || !(attached??binding.Initial).Current() || !binding.Current() || !custody.Current() ||
                binding.Follow?.Clear==false || !evidence.Current())return false;
            if(approved!=null && (evidence.Approved(approved.Endpoint,stop.Token)!=approved ||
                !linked.Current(linked.Proof) || observationCurrent?.Invoke()==false))return false;
            var (now,tick)=Sample();
            var active=attached??binding.Initial;
            if(!Window(active,now,tick) || !Windows(now,tick))return false;
            if(approved==null)return true;
            var l=linked.Proof;
            return l.Issued<=now && now<l.Expires && tick<l.Deadline &&
                !l.Revoked.IsCancellationRequested;
        }

        internal bool Run()
        {
            if(Interlocked.Exchange(ref entered,1)!=0)return Held();
            try
            {
                if(!sequence.Begin() || !Admission(binding.Initial))return Held();
                var original=binding.Initial;
                string mode=Text(original.Ticket,"mode");
                if(mode=="attached")
                {
                    if(binding.Count!=1 || binding.Follow!=null || !Bind(original,existing,null))return Held();
                    // Reattachment already has both launch records. Cold
                    // observation can arrive before worker-started is retained.
                    if(!LaunchRetained() || !Continuing())return Held();
                    original=original with {Current=()=>binding.Initial.Current() && Related(binding.Initial,existing)};
                }
                else if(mode!="startup" || existing!=null || (binding.Count==2)!=(binding.Follow!=null))
                    return Held();
                bool Live()
                {
                    if(!Current() || !binding.Current() || !evidence.Current())return false;
                    var (now,tick)=Sample();
                    return Windows(now,tick);
                }
                var b=binding with {Initial=original,Current=Live};
                if(!Live() || !Start(b) || !Confirm())return Held();
                return true;
            }
            catch {return Held();}
            finally
            {
                lost.Dispose();
                interrupt.Dispose();
                stop.Dispose();
            }
        }

        // Separate check-mode approval. Managed completion alone is insufficient:
        // the pinned Node process must also accept the original preflight.
        internal static bool Check(E.Binding b,E.Custody c,CancellationToken cancel,
            Func<string,CancellationToken,bool> accepted,Action interruptReads)
        {
            try
            {
                if(b.Mode!="check" || accepted==null || !cancel.CanBeCanceled ||
                    cancel.IsCancellationRequested || interruptReads==null)return false;
                using var wake=cancel.Register(interruptReads);
                return !cancel.IsCancellationRequested && E.Start(b,c,cancel) &&
                    !cancel.IsCancellationRequested && accepted(b.Seal,cancel) &&
                    !cancel.IsCancellationRequested;
            }
            catch {return false;}
        }

        // Enter separately inside the existing restricted principal. No access
        // to the operator object, signer, service streams or launch authority
        // beyond this one original slot. Null means held, never resubmit.
        internal sealed class Restricted
        {
            private readonly E.WorkerPolicy policy;
            private readonly PipeStream slot;
            private readonly CancellationToken revoked;
            private int used;
            internal Restricted(E.WorkerPolicy policy,PipeStream slot,CancellationToken revoked)
            {
                this.policy=policy; this.slot=slot; this.revoked=revoked;
            }
            internal E.WorkerOutcome Run(Action interruptReads)
            {
                try
                {
                    if(Interlocked.Exchange(ref used,1)!=0 || !revoked.CanBeCanceled ||
                        revoked.IsCancellationRequested || interruptReads==null)return null;
                    using var wake=revoked.Register(interruptReads);
                    bool Live()=>!revoked.IsCancellationRequested && policy.Current() && !revoked.IsCancellationRequested;
                    if(!Live())return null;
                    var result=E.StartWorker(policy with {Current=Live},slot);
                    return Live() && Pin(result.Receipt) &&
                        (result.State=="requested" && result.Client!=null ||
                         result.State=="skipped" && result.Client==null) ? result : null;
                }
                catch {return null;}
            }
        }
    }
}
