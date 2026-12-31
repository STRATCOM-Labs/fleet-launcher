// Input is a bounded projection from an independently protected original
// attachment. No transcript access. A tool observation never issues a receipt.
import { createHash } from 'node:crypto';
const sha=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>sha(JSON.stringify(x));
const pin=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const id=x=>typeof x==='string' && /^[a-zA-Z0-9_-]{1,160}$/.test(x);
const empty=x=>x!==null && typeof x==='object' && !Array.isArray(x) && Object.keys(x).length===0;
function check(ok){if(ok!==true)throw Error('held');}

export function confirmRoute(r,profile,registration,p,parent){
  check(r.profile===profile && r.registration===registration && pin(registration) && id(r.nativeId) &&
    r.client===p.pid && r.parent===parent && Number.isSafeInteger(parent) && parent>0 &&
    r.authenticated===true && r.exclusive===true && r.attached===true && pin(r.instance));
  for(const field of ['session','receipt','boot','console','created'])check(p[field]===r[field]);
  if(profile==='claude-enterprise'){
    check(parent===p.pid && r.service===null && r.origin===null &&
      /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(r.nativeId) &&
      digest(['enroll/v1',p.boot,p.operation,r.nativeId])===registration);
  }else{
    // A projected Session.Info retains the approved location digest only.
    const o=r.origin;
    check(profile==='opencode-go' && pin(r.service) && r.service!==r.instance &&
      o.id===r.nativeId && id(o.projectID) && pin(o.locationPin) && id(o.agent) && pin(o.modelPin));
  }
  return true;
}

export function confirmInitial(r,user,prompt){
  check(pin(prompt));
  if(r.profile==='claude-enterprise')check(user===null);
  else check(r.profile==='opencode-go' && user.type==='user' && id(user.id) &&
    typeof user.text==='string' && sha(user.text)===prompt && user.time!=null);
  return true;
}

// The existing authorized SDK owns authentication and session routing.
// A failed or lost response leaves the original reservation consumed.
export async function initialInstruction(client,r,text,prompt,current,reserve){
  check(r.profile==='opencode-go' && id(r.nativeId) && sha(text)===prompt && current());
  const api=client.session,send=api.prompt;
  check(typeof send==='function');
  reserve();
  check(client.session===api && api.prompt===send && current());
  const response=await send.call(api,{sessionID:r.nativeId,text});
  check(response?.error==null && client.session===api && api.prompt===send && current(true));
  return Object.freeze({state:'queued'});
}

export function nativeMessage(r,user,v,{task,operation,binding,prompt}){
  confirmInitial(r,user,prompt);
  let blocks,key;
  if(r.profile==='claude-enterprise'){
    check(v.session_id===r.nativeId && v.hook_event_name==='PostToolUse' &&
      v.tool_name==='mcp__fleet__fleet_pull' && id(v.tool_use_id) && empty(v.tool_input) &&
      (!Object.hasOwn(v.tool_response,'isError') || v.tool_response.isError===false));
    blocks=v.tool_response.content;
    key=[v.tool_use_id];
  }else{
    const a=v.assistant;
    check(v.sessionID===r.nativeId && v.initial===user.id && a.type==='assistant' &&
      id(a.id) && a.id!==user.id && a.agent===r.origin.agent && digest(a.model)===r.origin.modelPin &&
      a.time!=null && !Object.hasOwn(a,'error') && !Object.hasOwn(a,'retry') &&
      Array.isArray(a.content) && a.content.length===1);
    const t=a.content[0];
    check(t.type==='tool' && t.name==='fleet_pull' && id(t.id) && t.time!=null &&
      t.state.status==='completed' && empty(t.state.input));
    blocks=t.state.content;
    key=[user.id,a.id,t.id];
  }
  check(pin(task) && pin(operation) && pin(binding) && Array.isArray(blocks) && blocks.length===2 &&
    blocks.every(b=>b.type==='text' && typeof b.text==='string' && Object.keys(b).length===2) &&
    sha(blocks[0].text)===task && blocks[1].text===JSON.stringify({operation,binding}));
  return digest(['native-message/v1',r.profile,r.nativeId,...key]);
}
