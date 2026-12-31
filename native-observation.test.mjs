import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { nativeMessage, confirmRoute, initialInstruction } from './native-observation.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>sha(JSON.stringify(x));

export function sampleRoute(profile,registration,permit,parent,nativeId,initial){
  const go=profile==='opencode-go';
  const route={profile,registration,session:permit.session,receipt:permit.receipt,boot:permit.boot,
    console:permit.console,created:permit.created,client:permit.pid,parent,
    service:go?sha('service incarnation'):null,nativeId,
    instance:sha('worker incarnation'),authenticated:true,exclusive:true,attached:true,
    origin:go?{id:nativeId,projectID:'project',locationPin:sha('location'),agent:'review',modelPin:digest('model')}:null};
  const user=go?{type:'user',id:'original',text:initial,time:1}:null;
  return {route,user};
}

export function sampleTool(route,blocks,id){
  return route.profile==='claude-enterprise'?
    {session_id:route.nativeId,hook_event_name:'PostToolUse',tool_name:'mcp__fleet__fleet_pull',
      tool_use_id:id,tool_input:{},tool_response:{content:blocks}}:
    {sessionID:route.nativeId,initial:'original',assistant:{type:'assistant',id:'reply-'+id,
      agent:'review',model:'model',time:2,content:[{type:'tool',id,name:'fleet_pull',time:3,
        state:{status:'completed',input:{},content:blocks}}]}};
}
for(const profile of ['claude-enterprise','opencode-go']){
  const go=profile==='opencode-go';
  const id=go?'session':'1ff49ce8-a58b-4d15-9eb3-8e974fc88444';
  const permit={session:sha('session'),receipt:sha('receipt'),boot:sha('boot'),console:sha('console'),
    operation:sha('op'),pid:31,created:34};
  const registration=digest(['enroll/v1',permit.boot,permit.operation,id]);
  const {route,user}=sampleRoute(profile,registration,permit,go?35:31,id,'instruction');
  const ticket={operation:sha('op'),binding:sha('binding')};
  const blocks=[{type:'text',text:'approved'},{type:'text',text:JSON.stringify(ticket)}];
  const compare=(v,u=user)=>nativeMessage(route,u,v,{...ticket,task:sha('approved'),prompt:sha('instruction')});
  const native=()=>sampleTool(route,structuredClone(blocks),'call1');
  test(profile+' native event is bound to the exact original tool response',()=>{
    assert.equal(confirmRoute(route,profile,registration,permit,route.parent),true);
    assert.match(compare(native()),/^[a-f0-9]{64}$/);
    for(const key of ['authenticated','exclusive','attached','nativeId','receipt','parent','registration'])
      assert.throws(()=>confirmRoute({...route,[key]:null},profile,registration,permit,route.parent));
  });
  for(const kind of ['session','method','input','task','ticket','error','multiple']){
    test(profile+' rejects native event with substituted '+kind,()=>{
      const v=native(),t=go?v.assistant.content[0]:v;
      const body=go?t.state:t.tool_response;
      if(kind==='method')t[go?'name':'tool_name']='fleet_complete';
      if(kind==='session')v[go?'sessionID':'session_id']='another';
      if(kind==='input')(go?t.state:t)[go?'input':'tool_input']={unapproved:true};
      if(kind==='task')body.content[0].text='different';
      if(kind==='ticket')body.content[1].text='{}';
      if(kind==='error')(go?v.assistant:body)[go?'error':'isError']=true;
      if(kind==='multiple')body.content.push(body.content[1]);
      assert.throws(()=>compare(v));
    });
  }
  if(go){
    test('OpenCode rejects unconfirmed initial message, wrong project, model and retries',()=>{
      for(const field of ['text','id','type','time'])assert.throws(()=>compare(native(),{...user,[field]:null}));
      for(const field of ['agent','model','retry']){
        const v=native();v.assistant[field]='changed';assert.throws(()=>compare(v));
      }
      assert.throws(()=>confirmRoute({...route,origin:{...route.origin,id:'other'}},profile,registration,permit,route.parent));
    });
    test('OpenCode initial instruction consumes once and requires independent confirmation',async()=>{
      let count=0,reserved=false;
      const client={session:{prompt:async q=>{count++;assert.deepEqual(q,{sessionID:id,text:user.text});}}};
      const submit=()=>initialInstruction(client,route,user.text,sha(user.text),()=>true,
        ()=>{assert.equal(reserved,false);reserved=true;});
      assert.equal((await submit()).state,'queued');
      await assert.rejects(submit);
      assert.equal(count,1);
    });
  }
}
