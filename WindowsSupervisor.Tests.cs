#if FLEET_WIRE_TESTS
// Entirely inert. Only the OS-facing leaves of the original caller are replaced.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using E = Fleet.Operator.WindowsEntry;
using S = Fleet.Operator.WindowsSupervisor;

namespace Fleet.Operator
{
    public static class WindowsSupervisorTests
    {
        private static string H(object value) =>
            Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value))).ToLowerInvariant();
        private static JsonElement Json(object value)=>JsonSerializer.SerializeToElement(value);

        public static int Run()
        {
            E.CheckWireExamples();
            int checks=0,cases=0,passed=0,contradictions=0;
            void Assert(bool value,string label)
            {
                if(!value)throw new InvalidOperationException(label);
                checks++;
            }
            // Test reserved labels even when the approval and both projections
            // consistently assert the same invalid name. Include legal neighbors.
            var invalid=new[]{"b","g","con","prn","aux","nul","","1lane","lane_1","Lane",
                "lane.","-lane",new string('a',32)}
                .Concat(Enumerable.Range(0,10).SelectMany(i=>new[]{"com"+i,"lpt"+i})).ToArray();
            var valid=new[]{"a","b-1","g2","com10","lpt10","aux-1",new string('z',31)};
            foreach(var (profile,viaService) in new[]{("claude-enterprise",false),("opencode-go",false),("opencode-go",true)})
            foreach(bool cold in new[]{true,false})
            foreach(string fault in new[]{"ok","session","missing approval","worker","client","alias","service",
                "parent","startup","invocation","receipt","duplicate observation","expired permit","gate",
                "withdrawn permit","not ready","wrong registration","lost ack","substituted ack","order",
                "finished","retained","node","entry","missing journal","incomplete","task","operation",
                "scope","binding","pickup","result","complete","chain","duplicate task","omitted attempt",
                "late session","late service","late permit","late tick","late link","late record","late plan",
                "late approval","cancel","late withdrawal","late retained","late journal","late current",
                "owner","correlation","no approval source","no terminal","lost start","late endpoint","intent","id","revision","late association","late source",
                "late custody","late observation","late binding","late link tick","late evidence tick",
                "late journal wall","late journal tick","late dispute","late preflight","late grant",
                "late service window","missing decision","service process","wrong profile","wrong permit",
                "restored","tick regression","clock regression","cancel before","duplicate result","first task",
                "service mismatch","journal session","journal endpoint","late invalid approval","lost interrupt","withdrawn during start","expired during start","overflow","same result","queue","swapped",
                "lost at journal","late endpoint journal","late callback change","retained invocation","retained startup",
                "both lane","both owner","both approval","both b","both g","both nul",
                "first lane","first owner","first approval","all lane","all owner","all approval",
                "missing lane","missing owner","missing grant","zero owner","zero grant","same pins",
                "owner session","grant session","changed lane","changed owner","changed grant"}
                .Concat(invalid.Select(x=>"deny:"+x)).Concat(valid.Select(x=>"allow:"+x)))
            {
                if(!cold && fault is ("duplicate observation" or "order" or "late observation"))continue;
                cases++;
                using var kill=new CancellationTokenSource();
                using var permit=new CancellationTokenSource();
                using var revocation=new CancellationTokenSource();
                using var association=new CancellationTokenSource();
                string entry=H("entry"),binding=H("plan"),startup=H("launch"),attached=H("worker"),
                    inc=H("inc"),session=H("session"),invocation=H("invocation"),other=H("foreign");
                var worker=new S.Stamp(43,103,7);
                var client=new S.Stamp(42,102,7);
                var shared=viaService?new S.Stamp(40,99,7):null;
                int parent=shared?.Pid??42;
                string started=H(new object[]{"worker-start/v1",startup,invocation,42,"102"});
                string owner=H("owner"),approval=H("approval");
                bool deny=fault.StartsWith("deny:",StringComparison.Ordinal);
                bool allow=fault.StartsWith("allow:",StringComparison.Ordinal);
                string assignedLane=deny?fault[5..]:allow?fault[6..]:"lane";
                var original=new S.Original(profile,entry,session,startup,invocation,started,attached,inc,
                    worker,client,parent,shared,assignedLane,owner,approval);
                original=fault switch {
                    "missing lane"=>original with {Lane=null},
                    "missing owner"=>original with {Owner=null},
                    "missing grant"=>original with {Approval=null},
                    "zero owner"=>original with {Owner=new string('0',64)},
                    "zero grant"=>original with {Approval=new string('0',64)},
                    "same pins"=>original with {Approval=owner},
                    "owner session"=>original with {Owner=session},
                    "grant session"=>original with {Approval=session},
                    _=>original
                };
                var proof=new S.Link(profile,entry,session,startup,invocation,started,attached,inc,worker,client,
                    parent,shared,100,115,fault=="late link tick"?15:35,association.Token);
                proof=fault switch {
                    "session"=>proof with {SessionPin=other},
                    "startup"=>proof with {Startup=other},
                    "invocation"=>proof with {Invocation=other},
                    "receipt"=>proof with {Started=other},
                    "parent"=>proof with {Parent=41},
                    "alias"=>proof with {Worker=client},
                    _=>proof
                };
                if(fault=="wrong profile")original=original with {Profile="other"};
                if(fault=="service")original=original with {Service=new S.Stamp(40,98,7)};
                long now=100,tick=10;
                int starts=0,interrupts=0,reads=0; bool starting=false;
                bool collecting=false,afterJournal=false,observedCancellation=false;
                E.Endpoint Endpoint(bool start)
                {
                    string seal=start?startup:attached;
                    var ticket=Json(new {mode=start?"startup":"attached",seal,incarnation=start?H("early"):inc,
                        endpoint=H(seal),pid=start?41:43,parent=start?30:parent,expires=fault=="late endpoint"?110:118});
                    var f=new E.RegistrationFence(fault=="wrong registration"?other:seal,fault=="wrong permit"?null:H("permits"),
                        100,fault=="expired permit"?100:fault=="late permit"?110:120,25,fault=="gate"?null:new object(),permit.Token);
                    return new E.Endpoint(ticket,null,start?101:103,default,null,null,null,()=>(!collecting || fault!="late source") && (!afterJournal || fault!="late endpoint journal"),f);
                }
                var endpoint=Endpoint(false);
                var feed=cold?new E.Supervision():null;
                var b=new E.Binding(entry,"run",Json(new {issued=90,expires=fault=="late plan"?110:130}),
                    Json(new {issued=90,expires=fault=="late preflight"?110:135}),Json(new {issued=90,expires=fault=="late grant"?110:140}),default,null,
                    ()=>!collecting || fault!="late binding",cold?Endpoint(true):endpoint,feed,cold?2:1,null,null,7,
                    new E.EnrollmentFence(entry,binding,cold?startup:attached,H("roster"),H("policy"),kill.Token));
                var service=new E.ServiceApproval("fixture",null,null,null,null,null,null,profile,
                    "run",entry,binding,7,111,12,90,fault=="late service window"?110:145,H("decision"));
                var c=new E.Custody(null,null,null,null,null,null,0,null,null,()=>!collecting || fault!="late custody",service);
                var a=new S.Association(proof,null,null,_=>(!collecting || fault!="late association") && (!afterJournal || fault!="late dispute"));
                S.Attempt Task(int id)
                {
                    string operation=H(new {id}),token=H(new[]{"binding",operation}),intent=H(new[]{"intent",operation});
                    // Recompute both correlations from the substituted fields.
                    // Journal and completion match, so their equality is insufficient.
                    string lane=assignedLane,actor=owner,grant=approval;
                    if(fault=="all lane" || (id==1 && fault=="first lane"))lane="other";
                    if(fault=="all owner" || (id==1 && fault=="first owner"))actor=other;
                    if(fault=="all approval" || (id==1 && fault=="first approval"))grant=other;
                    if(id==2)
                    {
                        if(fault=="both owner")actor=other;
                        if(fault=="both approval")grant=other;
                        lane=fault switch {"both lane"=>"other","both b"=>"b","both g"=>"g","both nul"=>"nul",_=>lane};
                    }
                    S.Step Step(string stage,string previous,string result)
                    {
                        string head=H(new[]{operation,stage,"head"}).Substring(0,40);
                        string receipt=H(new[]{operation,stage});
                        string correlation=H(new object[]{"native-evidence/v1",profile,lane,actor,session,
                            grant,operation,stage,head,token,previous,receipt,result});
                        return new S.Step(head,previous,receipt,result,correlation);
                    }
                    var pickup=Step("pickup",intent,null);
                    return new S.Attempt(session,lane,actor,grant,H(new[]{"id",operation}),id,
                        H(new[]{"task",operation}),H(new[]{"scope",operation}),H("queue"),operation,token,intent,pickup,
                        Step("complete",pickup.Receipt,H(new[]{"result",operation})));
                }
                var one=Task(1);
                var two=Task(2);
                if(fault=="same result")
                {
                    var p=two.Complete;
                    var changedProof=p with {Result=one.Complete.Result,Correlation=H(new object[]{
                        "native-evidence/v1",profile,"lane",owner,session,approval,two.Operation,"complete",
                        p.Head,two.Binding,p.Previous,p.Receipt,one.Complete.Result})};
                    two=two with {Complete=changedProof};
                }
                var journal=new S.Journal(entry,binding,attached,session,true,new[]{one,two});
                var changed=fault switch {
                    "queue"=>two with {Queue=other},"id"=>two with {Id=other},"revision"=>two with {Revision=3},
                    "intent"=>two with {Intent=other},"duplicate result"=>two with {Complete=one.Complete},
                    "task"=>two with {Task=other},"scope"=>two with {Scope=other},
                    "operation"=>two with {Operation=other},"owner"=>two with {Owner=other},
                    "binding"=>two with {Binding=other},"pickup"=>two with {Pickup=one.Pickup},
                    "complete"=>two with {Complete=one.Complete},
                    "chain"=>two with {Complete=two.Complete with {Previous=one.Pickup.Receipt}},
                    "result"=>two with {Complete=two.Complete with {Result=other}},
                    "correlation"=>two with {Pickup=two.Pickup with {Correlation=other}},
                    "duplicate task"=>one,_=>two
                };
                if(fault is "chain" or "correlation" or "duplicate task")
                    journal=journal with {Attempts=new[]{one,changed}};
                var opening=new S.End(startup,H(new[]{"peer-end/v1",startup,"requested",H("cold")}),true);
                var closing=new S.End(attached,H(new[]{"peer-end/v1",attached,"closed",H("done")}),true);
                var ends=cold?new[]{opening,closing}:new[]{closing};
                string Final()=>H(new {binding,receipts=ends.Select(x=>x.Receipt).ToArray()});
                var decisions=new Dictionary<(string,string),string> {
                    [("invocation",startup)]=invocation,[("worker-started",startup)]=started,
                    [("terminal",startup)]=opening.Receipt,[("terminal",attached)]=closing.Receipt,
                    [("finished",binding)]=Final()
                };
                if(fault=="missing decision")decisions.Remove(("terminal",attached));
                if(fault=="lost ack")ends[^1]=closing with {Acknowledged=false};
                if(fault=="substituted ack")ends[^1]=closing with {Receipt=other};
                if(fault=="order")Array.Reverse(ends);
                if(fault=="retained invocation")decisions[("invocation",startup)]=other;
                if(fault=="retained startup")decisions[("worker-started",startup)]=other;
                if(fault=="finished")decisions[("finished",binding)]=other;
                if(fault=="retained")decisions[("terminal",attached)]=other;
                S.Completion Collect(CancellationToken token)
                {
                    collecting=true;
                    if(fault=="late session")original=original with {SessionPin=other};
                    if(fault=="late service")original=original with {Service=new S.Stamp(40,98,7)};
                    if(fault is "late permit" or "late plan" or "late endpoint" or "late preflight"
                        or "late grant" or "late service window")now=110;
                    if(fault is "late evidence tick" or "late link tick")tick=15;
                    if(fault=="clock regression")now=99;
                    if(fault=="tick regression")tick=9;
                    if(fault=="late tick")tick=25;
                    if(fault=="late link")now=115;
                    if(fault=="late record")now=110;
                    if(fault=="late approval")association.Cancel();
                    if(fault=="cancel")kill.Cancel();
                    if(fault=="late withdrawal"){permit.Cancel();observedCancellation=token.IsCancellationRequested;}
                    if(fault=="no terminal")return null;
                    if(fault=="overflow")return new S.Completion(entry,binding,true,ends,Final(),new S.Attempt[65]);
                    if(fault=="swapped")return new S.Completion(entry,binding,true,ends,Final(),new[]{two,one});
                    if(fault=="late callback change")
                    {
                        ends[^1]=closing with {Receipt=other};
                        return new S.Completion(entry,binding,true,ends,H(new {binding,receipts=(cold?
                            new[]{opening,closing}:new[]{closing}).Select(x=>x.Receipt).ToArray()}),new[]{one,two});
                    }
                    return new S.Completion(fault=="entry"?other:entry,binding,fault!="node",ends,Final(),
                        fault=="omitted attempt"?new[]{one}:new[]{fault=="first task"?one with {Task=other}:one,changed});
                }
                S.Original Approved(string seal,CancellationToken token) =>
                    seal==attached && fault!="missing approval"?original:null;
                S.Journal Retained(CancellationToken token)
                {
                    afterJournal=true;
                    if(fault=="late journal")revocation.Cancel();
                    if(fault=="lost at journal")association.Cancel();
                    if(fault=="late journal wall")now=115;
                    if(fault=="late journal tick")tick=25;
                    if(fault=="late invalid approval")original=null;
                    if(fault=="changed lane")original=original with {Lane="other"};
                    if(fault=="changed owner")original=original with {Owner=other};
                    if(fault=="changed grant")original=original with {Approval=other};
                    if(fault=="journal session")return journal with {Session=other};
                    if(fault=="journal endpoint")return journal with {Endpoint=other};
                    return fault=="missing journal"?null:journal with {Complete=fault!="incomplete"};
                }
                bool Current()
                {
                    if(fault=="late callback change" && collecting)ends[^1]=closing;
                    return (!collecting || fault!="late current") && (!starting || fault!="withdrawn during start");
                }
                var audit=new S.Evidence(fault=="no approval source"?null:Approved,Retained,Collect,
                    Current,100,fault=="late record"?110:150,fault=="late evidence tick"?15:40,revocation.Token);
                S call=null;
                bool Start(E.Binding record,CancellationToken token)
                {
                    starts++;
                    starting=true;
                    if(fault=="expired during start")now=150;
                    if(fault is "withdrawn during start" or "expired during start")
                    {
                        if(record.Current())starts++;
                        return false;
                    }
                    if(fault=="lost start" || !record.Current())return false;
                    if(!cold)return record.Initial.Current();
                    feed.Arm(invocation);
                    var obs=new E.Observed(endpoint,null,startup,invocation,shared!=null,()=>!collecting || fault!="late observation");
                    if(!call.Observe(obs,a))return false;
                    if(fault=="duplicate observation")return call.Observe(obs,a);
                    return feed.Take(long.MaxValue,token).Current() && record.Current();
                }
                string Decision(string domain,string key)
                {
                    reads++;
                    if(fault=="late retained" && domain=="finished")now=150;
                    return decisions[(domain,key)];
                }
                var inert=new S.Inert(Start,()=>now,()=>tick,
                    e=>ReferenceEquals(e,endpoint)?(fault=="worker"?worker with {Created=104}:worker):new S.Stamp(41,101,7),
                    ()=>fault=="client"?client with {Created=100}:client,()=>fault=="service process"?new S.Stamp(40,98,7):fault=="service mismatch"?new S.Stamp(41,99,7):shared,
                    e=>fault!="not ready",Decision);
                if(fault=="withdrawn permit")permit.Cancel();
                string label=profile+"/"+viaService+"/"+cold+"/"+fault;
                try
                {
                    call=new S(b,c,cold?null:a,audit,kill.Token,fault=="lost interrupt"?null:()=>interrupts++,inert);
                    if(fault=="cancel before")kill.Cancel();
                    if(fault=="restored"){association.Cancel();original=original with {SessionPin=session};}
                    bool ok=call.Run();
                    Assert(ok==(fault=="ok" || allow),label);
                    if(fault.StartsWith("both ",StringComparison.Ordinal) ||
                        fault is "first lane" or "first owner" or "first approval" or "all lane" or "all owner" or "all approval")
                    {
                        Assert(afterJournal && interrupts==1,label+"/compare retained attempts");
                        contradictions++;
                    }
                    if(deny || fault is "missing lane" or "missing owner" or "missing grant" or "zero owner"
                        or "zero grant" or "same pins" or "owner session" or "grant session")
                        Assert(!collecting && !afterJournal && (cold || starts==0),label+"/before attachment");
                    if(ok){passed++;Assert(collecting && reads>=4 && afterJournal && interrupts==0,label+"/receipts");}
                    if(fault=="late withdrawal")Assert(observedCancellation && interrupts==1,label+"/interrupt pending read");
                    Assert(starts<=1,label+"/no action when stale");
                    int before=starts;
                    Assert(!call.Run() && starts==before,label+"/no replay");
                    if(fault is "expired permit" or "gate" or "withdrawn permit" or "not ready" or "wrong registration" ||
                        !cold && fault is ("session" or "service" or "worker" or "client" or "missing approval"
                            or "retained invocation" or "retained startup"))
                        Assert(starts==0,label+"/before start");
                }
                catch(InvalidOperationException) when(call==null && fault is ("no approval source" or "lost interrupt"))
                {
                    Assert(starts==0,label+"/missing authority");
                }
            }
            Assert(passed==6*(1+valid.Length),"valid lanes on all six paths");
            Assert(contradictions==72,"matching projections rejected on every path");
            Assert(cases==609+6*(17+invalid.Length+valid.Length),"scenario count");
            return checks;
        }
    }
}
#endif
