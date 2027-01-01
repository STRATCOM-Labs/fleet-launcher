// In-process operator entry. Never imported by the command running as the worker.
import { createHash } from 'node:crypto';
import { isProxy } from 'node:util/types';
import { openEnrollment, readiness } from './enrollment.mjs';

const freeze=Object.freeze,held=freeze({state:'held'}),refuse=async()=>held;
const closed=freeze({check:()=>held,activate:refuse,listen:refuse,accept:refuse,issues:refuse,revoke:refuse});
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
function check(ok){if(ok!==true)throw Error('held');}
function trusted(source,keys){
  check(source!==null&&typeof source==='object'&&!isProxy(source));
  const methods=keys.split(' ').map(k=>{
    const f=Object.getOwnPropertyDescriptor(source,k);
    check(typeof f?.value==='function');
    return [k,f.value];
  });
  const live=()=>{
    check(!('graphql' in source)&&!('spawn' in source)&&
      methods.every(([k,f])=>Object.getOwnPropertyDescriptor(source,k)?.value===f));
    return true;
  };
  return freeze({live,...Object.fromEntries(methods.map(([k,f])=>[k,(...args)=>{
    live();return f.call(source,...args);
  }]))});
}

// authority is the existing durable operator. The Windows compartment owns
// CNG, the installation client, the one-use listener and the console writer.
export function openWindowsHost(profile,plan,authority,windows){
  try{
    const policy=trusted(authority,'now preflight approval reserve commit revoke endpoint');
    const os=trusted(windows,'ready signAssertion exchange listenOnce verifyPeer worker openWorker'+(plan.kind==='contents'?' cancel pending':''));
    const cancel=plan.kind==='contents'?windows.cancel.bind(windows):undefined;
    const initial=hash(plan),kind=plan.kind,principal=plan.operator,worker=plan.worker;
    let enrollment,state='new',serving=false;
    const consumed=new Set();
    function current(){
      check(policy.live()&&os.live()&&initial===hash(plan)&&state!=='held'&&state!=='revoked'&&
        os.ready(profile,principal,worker)===true);
      return true;
    }
    const host=freeze({
      now:()=>policy.now(),preflight:()=>{current();return policy.preflight();},
      approval:policy.approval,reserve:policy.reserve,commit:policy.commit,revoke:policy.revoke,
      signer:freeze({keyID:plan.key,signAssertion:(key,app,issued,expires,guard)=>{
        check(key===plan.key&&app===plan.github.appId&&current());
        return os.signAssertion(key,app,issued,expires,guard);
      }}),
      exchange:(request,guard)=>{
        current();
        return os.exchange(request,guard);
      },
      workerLaunch:freeze({
        attest:target=>{current();return os.worker(target);},
        open:(image,args,options,guard)=>{
          check(current()&&options?.shell===false&&options.windowsHide===false&&options.detached===false);
          return os.openWorker(image,args,options,guard);
        }
      })
    });
    function ready(){
      try{current();return readiness(profile,host);}catch{return held;}
    }
    async function activate(){
      if(state!=='new')return held;
      state='pending';
      try{
        check(ready().state==='ready-for-owner-review');
        enrollment=openEnrollment(profile,plan,host);
        const result=await enrollment.activate();
        check(result.state==='enrolled'&&state==='pending'&&current());
        state='active';return result;
      }catch{state='held';return held;}
    }
    async function accept(signalReady){
      if(state!=='active'||serving||kind!=='contents')return held;
      serving=true;
      let connection,opened=false,cancelled=false;
      function retire(){
        state='held';
        if(opened&&!cancelled&&!connection){
          cancelled=true;
          try{cancel();}catch{}
        }
      }
      try{
        check(current()&&enrollment.current());
        const authorized=policy.endpoint(initial);
        check(enrollment.current());
        const {mode,seal,endpoint,incarnation,pid,parent,expires}=authorized;
        const id=hash(authorized);
        check(['startup','attached'].includes(mode)&&[seal,endpoint,incarnation].every(pin)&&
          new Set([seal,endpoint,incarnation]).size===3&&
          [pid,parent,expires].every(n=>Number.isSafeInteger(n)&&n>0)&&pid!==parent&&expires<=plan.expires);
        const keys=[seal,endpoint,incarnation];
        check(keys.every(key=>!consumed.has(key)));
        check(enrollment.current(expires));
        for(const key of keys)consumed.add(key);
        let last=0,listening=false;
        function valid(){
          check(state==='active'&&current()&&enrollment.current()&&hash(authorized)===id&&
            hash(policy.endpoint(initial))===id);
          const now=policy.now();
          check(Number.isSafeInteger(now)&&now>=plan.issued&&now>=last&&now<expires&&enrollment.current(expires));
          last=now;return true;
        }
        valid();
        opened=true;
        connection=await os.listenOnce(freeze({endpoint,seal,mode,pid,parent,incarnation,expires}),valid,release=>{
          check(!listening&&valid());
          listening=true;
          if(signalReady)signalReady({valid,retire,release,confirmed:()=>os.pending(seal)});
          else release?.(true);
          return true;
        });
        check(listening&&valid());
        const {socket,io,output}=connection;
        const write=output?.write;
        function attest(channel,proof,stream){
          check(channel===socket&&connection.socket===socket&&connection.io===io&&io.pid===pid&&
            io.parent===parent&&proof===seal&&stream===output&&connection.output===output&&
            output?.write===write&&valid()&&os.verifyPeer(connection,id,seal)===true&&valid());
          return true;
        }
        attest(socket,seal,output);
        check(mode==='startup'?output===null:typeof write==='function'&&output!==socket);
        const result=await enrollment.serve(socket,freeze({io,mode,attest,output}));
        check(mode==='startup'?['skipped','requested'].includes(result.state):result.state==='closed');
        return result;
      }catch{retire();return held;}
      finally{
        serving=false;
        try{if(connection&&!connection.socket.writableEnded)connection.socket.end();}catch{state='held';}
        finally{try{connection?.dispose?.();}catch{state='held';}}
        if(state!=='active')return held;
      }
    }
    async function listen(){
      let ready;
      const available=new Promise(resolve=>{ready=resolve;});
      const outcome=accept(ready);
      outcome.then(()=>ready(false),()=>ready(false));
      const pending=await available;
      if(!pending)return held;
      // Let an already failed bind settle before releasing the waiting peer.
      await new Promise(resolve=>setImmediate(resolve));
      try{
        check(serving&&state==='active'&&pending.confirmed()===true&&pending.valid());
        pending.release?.(true);
      }catch{
        pending.retire();
        pending.release?.(false);
        return held;
      }
      return freeze({state:'listening',outcome});
    }
    return freeze({check:ready,activate,listen,accept:()=>accept(),
      issues:async station=>state==='active'&&kind==='issues'?enrollment.issues(station):held,
      async revoke(){
        if(!enrollment||state==='revoked')return held;
        state='revoking';
        try{return await enrollment.revoke();}finally{state='revoked';}
      }
    });
  }catch{return closed;}
}

// Fixed method mapping for the separately supervised Windows components.
// Projection of managed Task, JsonElement, handles and events into JS is an
// in-process host prerequisite. No method is selected by configuration text.
export function openManagedWindowsHost(profile,plan,authority,station){
  try{
    const original=station.operator;
    const native=trusted(original,'SignAssertion Exchange BindRefs View Commit Issue ListenOnce VerifyPeer OriginalOutput Withdraw'+(plan.kind==='issues'?' Repository':''));
    const supervisor=trusted(station,'ready installation channel worker workerSlot console stream child refs'+(plan.kind==='contents'?' cancel dispose pending':''));
    const {stop}=station;
    const cancel=plan.kind==='contents'?station.cancel.bind(station):undefined;
    const dispose=plan.kind==='contents'?station.dispose.bind(station):undefined;
    const github=plan.github;
    let receiver;
    function live(){
      check(station.operator===original&&station.stop===stop&&!!stop&&
        native.live()&&supervisor.live()&&supervisor.ready(profile,plan.operator,plan.worker)===true);
      return true;
    }
    const confirmed=new Map();
    let repository;
    function repo(){
      const r=native.Repository();
      check(r.node===github.repositoryId&&r.number===github.repositoryNumber&&
        typeof r.fullName==='string'&&/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/.test(r.fullName)&&
        !r.fullName.endsWith('\n'));
      const id=hash([r.node,r.number,r.fullName]);
      repository??=id;
      check(repository===id);
      return {id:r.node,base:'https://api.github.com/repos/'+r.fullName};
    }
    function exactIssue(method,input,row){
      const {id,base}=repo();
      check(input.repositoryId===id&&row!==null&&typeof row==='object'&&typeof row.node_id==='string'&&
        Number.isSafeInteger(row.id)&&row.id>0&&typeof row.body==='string');
      if(method==='comment'){
        const original=confirmed.get(input.number);
        check(original?.id===input.issue&&original.repositoryId===id&&original.number===input.number&&
          row.issue_url===base+'/issues/'+original.number&&row.url===base+'/issues/comments/'+row.id&&
          (!Object.hasOwn(row,'repository_url')||row.repository_url===base)&&row.body===input.body);
        confirmed.delete(input.number);
        return freeze({repositoryId:id,number:original.number,issue:original.id,id:row.node_id,content:hash(row.body)});
      }
      check(typeof row.title==='string'&&!Object.hasOwn(row,'pull_request')&&Number.isSafeInteger(row.number)&&
        row.number>0&&row.repository_url===base&&row.url===base+'/issues/'+row.number&&
        (method==='read'?row.number===input.number:row.title===input.title&&row.body===input.body));
      const issue=freeze({repositoryId:id,number:row.number,id:row.node_id,content:hash([row.title,row.body])});
      if(method==='read'){
        const previous=confirmed.get(issue.number);
        check(!previous||hash(previous)===hash(issue));
        confirmed.set(issue.number,issue);
      }
      return issue;
    }
    const windows={
      ready:live,cancel,pending:seal=>live()&&supervisor.pending(seal)===true,
      signAssertion:(key,app,iat,exp,guard)=>{
        live();return native.SignAssertion(key,app,iat,exp,guard);
      },
      async exchange(q,guard){
        check(live()&&q.installationId===github.installationId&&q.audience===plan.audience&&
          q.repository_ids.length===1&&q.repository_ids[0]===github.repositoryNumber);
        if(plan.kind==='contents'){
          const {ledger,journal,repository}=supervisor.refs();
          check(ledger!==journal&&repository===github.repositoryId);
          native.BindRefs(ledger,journal);
        }
        const expiry=await native.Exchange(q.assertion,guard,stop);
        check(live()&&Number.isSafeInteger(expiry));
        function inspect(){
          live();
          if(plan.kind==='issues')repo();
          const f=supervisor.installation();
          check(f.expires===expiry);return f;
        }
        function issue(method){
          return async(input,allow)=>{
            check(live()&&repo().id===input.repositoryId);
            if(method==='comment')check(confirmed.get(input.number)?.id===input.issue);
            const row=await native.Issue(method,input,()=>{repo();return allow();},stop);
            live();return exactIssue(method,input,row);
          };
        }
        const capability=plan.kind==='contents'?freeze({inspect,
          view(data,allow){live();return native.View(data,allow,stop);},
          commit(data,allow){live();return native.Commit(data,allow,stop);}
        }):freeze({inspect,create:issue('create'),read:issue('read'),comment:issue('comment')});
        return freeze({audience:plan.audience,capability});
      },
      async listenOnce(ticket,guard,ready){
        check(live()&&guard());
        const original=supervisor.channel(ticket);
        const {process,created,io,writer}=original;
        check(io.pid===ticket.pid&&io.parent===ticket.parent&&original.seal===ticket.seal&&
          original.incarnation===ticket.incarnation);
        check(guard());
        const pipe=await native.ListenOnce(ticket.endpoint,process,created,guard,stop,ready);
        let disposed=false;
        function release(){
          if(disposed)return;
          disposed=true;
          dispose(pipe);
        }
        try{
          const current=()=>!disposed&&live()&&station.operator!==undefined&&original.process===process&&original.created===created&&
            original.io===io&&original.writer===writer&&original.seal===ticket.seal&&original.incarnation===ticket.incarnation&&
            supervisor.channel(ticket)===original&&native.VerifyPeer(pipe,process,created)===true;
          check(current());
          const socket=supervisor.stream(pipe);
          const output=ticket.mode==='startup'?null:supervisor.console(
            native.OriginalOutput(writer,x=>x===writer&&current()),writer);
          check(current());
          const link=freeze({io,socket,output,dispose:release});
          receiver={link,current,seal:ticket.seal};
          return link;
        }catch{release();throw Error("held");}
      },
      verifyPeer:(link,id,seal)=>link===receiver?.link&&seal===receiver.seal&&receiver.current(),
      worker:target=>{live();return supervisor.worker(target);},
      openWorker(image,args,options,guard){
        check(live()&&options.stdio==='inherit'&&options.shell===false&&options.windowsHide===false&&options.detached===false);
        const slot=supervisor.workerSlot();
        const worker=trusted(slot,'Open');
        const child=worker.Open(image,args,options.cwd,()=>{
          check(live()&&worker.live()&&supervisor.workerSlot()===slot);
          return guard();
        });
        return supervisor.child(child);
      }
    };
    const host=openWindowsHost(profile,plan,authority,windows);
    return freeze({...host,async revoke(){
      try{return await host.revoke();}finally{native.Withdraw();}
    }});
  }catch{return closed;}
}
