// Trusted bootstrap owns the operator binding and output. Raw arguments
// select a profile only. They never carry deployment or operator evidence.
import {isProxy} from 'node:util/types'
import {createComposeCommand} from './compose-command.mjs'

const freeze=Object.freeze
const held=freeze({state:'held',executable:false,exitCode:2})
const complete=freeze({state:'complete',executable:false,exitCode:0})
const profile='opencode-go'

function selectsCompose(argv){
  if(isProxy(argv) || !Array.isArray(argv) || Object.getPrototypeOf(argv)!==Array.prototype ||
    Reflect.ownKeys(argv).length!==3)return false
  const length=Object.getOwnPropertyDescriptor(argv,'length')
  const backend=Object.getOwnPropertyDescriptor(argv,'0')
  const selection=Object.getOwnPropertyDescriptor(argv,'1')
  return length?.value===2 && backend?.enumerable===true && backend.value==='compose' &&
    selection?.enumerable===true && selection.value===profile
}

// Call only inside the existing trusted bootstrap with its original
// authenticated operator. The binding is never obtained from a worker, CLI
// value, environment variable or ambient discovery. The command carries
// its own deployment verification, custody checks and Entry handoff.
// Each CLI instance reports a single bounded command outcome.
export function createComposeCli(operator){
  const supplied=arguments.length===1 && operator!==null && operator!==undefined
  let used=false,stopped=false,command
  function cancel(){
    if(!stopped){
      stopped=true
      const pending=command
      command=undefined
      pending?.cancel()
    }
    return held
  }

  async function run(argv){
    if(used || stopped)return cancel()
    if(arguments.length!==1 || !selectsCompose(argv))return held
    used=true
    if(!supplied)return cancel()
    try{
      command=createComposeCommand(profile,operator)
      const result=await command.run()
      if(stopped || result.state!=='complete' || result.executable!==false)return cancel()
      command=undefined
      return complete
    }catch{return cancel()}
  }

  return freeze({run,cancel})
}
