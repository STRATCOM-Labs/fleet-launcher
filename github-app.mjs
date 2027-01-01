// Operator-only binding. It never acquires credentials or accepts a URL,
// command, arbitrary query, additional repository or alternate transport.
import { isProxy } from 'node:util/types';

const freeze=Object.freeze;
const check=v=>{if(!v)throw Error('held');};
const positive=n=>Number.isSafeInteger(n)&&n>0;
const oid=s=>typeof s==='string'&&/^[a-f0-9]{40}$/.test(s)&&!/^0+$/.test(s);
const nodeID=s=>typeof s==='string'&&/^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(s);
const policyFields='kind appId installationId repositoryId repositoryNumber incarnation';
const observationFields=policyFields+' issued expires authenticated active operatorOnly private repositoryCount permissions';
function field(o,k){
  check(o!==null && typeof o==='object' && !isProxy(o));
  const d=Object.getOwnPropertyDescriptor(o,k);
  check(d?.enumerable===true && Object.hasOwn(d,'value'));
  return d.value;
}
function exact(o,fields){
  check(o!==null && typeof o==='object' && !isProxy(o) && Object.getPrototypeOf(o)===Object.prototype);
  const names=fields.split(' ');
  check(Reflect.ownKeys(o).length===names.length);
  return freeze(Object.fromEntries(names.map(k=>[k,field(o,k)])));
}
export function installationPin(raw,lane){
  const p=exact(raw,policyFields);
  check(p.kind==='installation' && positive(p.appId)&&positive(p.installationId)&&positive(p.repositoryNumber));
  check(nodeID(p.repositoryId)&&p.repositoryId===lane.repositoryId &&
    typeof p.incarnation==='string'&&/^[a-f0-9]{64}$/.test(p.incarnation)&&!/^0+$/.test(p.incarnation));
  return p;
}

// Only the canonical authority's batched ref/blob view and compare-and-set
// document can reach these two typed operator methods.
const mutation='mutation LedgerCommit($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid} ref{id}}}';
const fragment='... on Ref{id prefix repository{id isPrivate} target{oid}}';
const names=freeze({work:'ledger.json',tasks:'assignments.json',log:'authority.json'});
function view(doc,raw,lane){
  const keys=Object.keys(names).filter(k=>Object.hasOwn(raw,k));
  const vars=exact(raw,'ledger journal'+(keys.length?' repo '+keys.join(' '):''));
  check(vars.ledger===lane.refId&&vars.journal===lane.journalRefId);
  let declaration='',objects='';
  if(keys.length){
    check(vars.repo===lane.repositoryId);
    declaration=',$repo:ID!'+keys.map(k=>',$'+k+':String!').join('');
    for(const k of keys)check(typeof vars[k]==='string'&&oid(vars[k].slice(0,40))&&
      vars[k].slice(40)===':'+names[k]);
    if(vars.work&&vars.tasks)check(vars.work.slice(0,40)===vars.tasks.slice(0,40));
    const blobs=keys.map(k=>k+':object(expression:$'+k+'){... on Blob{isBinary isTruncated text}}').join(' ');
    objects=' repo:node(id:$repo){... on Repository{id isPrivate '+blobs+'}}';
  }
  check(doc==='query AuthorityView($ledger:ID!,$journal:ID!'+declaration+'){ledger:node(id:$ledger){'+
    fragment+'} journal:node(id:$journal){'+fragment+'}'+objects+' rateLimit{remaining cost resetAt}}');
  return vars;
}
function commit(raw,lane){
  const input=exact(exact(raw,'input').input,'branch expectedHeadOid message fileChanges');
  const branch=exact(input.branch,'id'),message=exact(input.message,'headline');
  const work=branch.id===lane.refId;
  check((work||branch.id===lane.journalRefId)&&oid(input.expectedHeadOid));
  check(message.headline===(work?'Advance task ledger':'Preserve operator decision'));
  const {additions}=exact(input.fileChanges,'additions');
  check(Array.isArray(additions)&&!isProxy(additions)&&additions.length===1&&Reflect.ownKeys(additions).length===2);
  const entry=exact(field(additions,'0'),'path contents');
  check(entry.path===(work?names.work:names.log)&&typeof entry.contents==='string'&&entry.contents.length>0&&
    Buffer.from(entry.contents,'base64').toString('base64')===entry.contents);
  return freeze({branch,expectedHeadOid:input.expectedHeadOid,message,fileChanges:freeze({additions:freeze([entry])})});
}

export function bindInstallation(raw,lane,device){
  const policy=installationPin(raw,lane);
  const {refId,journalRefId,repositoryId}=lane;
  const route=freeze({refId,journalRefId,repositoryId});
  check([refId,journalRefId].every(nodeID)&&new Set(Object.values(route)).size===3);
  const handle=device.githubApp,now=device.now;
  const {inspect,view:read,commit:write}=exact(handle,'inspect view commit');
  check([inspect,read,write,now].every(f=>typeof f==='function'));
  let stopped=false,checking=false,busy=false,previous=0,window=null;
  function pinned(){
    check(device.githubApp===handle && !('graphql' in device) && device.now===now &&
      field(handle,'inspect')===inspect && field(handle,'view')===read && field(handle,'commit')===write &&
      Reflect.ownKeys(handle).length===3);
  }
  function current(){
    try{
      check(!stopped&&!checking);checking=true;
      pinned();
      const f=exact(inspect.call(handle),observationFields);
      for(const k of Object.keys(policy))check(f[k]===policy[k]);
      const access=exact(f.permissions,'metadata contents');
      check(access.metadata==='read'&&access.contents==='write'&&f.repositoryCount===1&&
        f.authenticated===true&&f.active===true&&f.operatorOnly===true&&f.private===true);
      check(positive(f.issued)&&positive(f.expires)&&f.expires>f.issued&&f.expires-f.issued<=3600000);
      window??=freeze({issued:f.issued,expires:f.expires});
      check(window.issued===f.issued&&window.expires===f.expires);
      const t=now.call(device);
      check(positive(t)&&t>=previous&&t>=f.issued&&t<f.expires);
      previous=t;
      pinned();check(!stopped);
      return true;
    }catch{stopped=true;throw Error('held');}
    finally{checking=false;}
  }
  async function graphql(doc,vars,enclosing){
    let open=false,used=false;
    try{
      check(!busy&&!stopped&&!isProxy(vars));busy=true;
      const change=doc===mutation;
      const request=change?commit(vars,route):view(doc,vars,route);
      // The trusted operator calls this final guard once, synchronously,
      // immediately before its single physical submission. No later retry.
      const guard=()=>{
        if(!open||used){stopped=true;throw Error('held');}
        used=true;
        try{
          current();
          if(enclosing!==undefined)check(enclosing(change)===true);
          return current();
        }catch{stopped=true;throw Error('held');}
      };
      current();
      open=true;
      const pending=(change?write:read).call(handle,request,guard);
      open=false;
      const result=await pending;
      check(used);current();
      return exact(result,'data');
    }catch{stopped=true;throw Error('held');}
    finally{busy=false;open=false;}
  }
  current();
  return freeze({current,graphql});
}
