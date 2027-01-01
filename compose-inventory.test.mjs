// Run only with the separately verified Entry source, dependency pins, and
// home profile staged beside this test in isolated offline scratch.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {lstatSync,readFileSync} from 'node:fs'
import {test} from 'node:test'
import {inventory} from './compose-inventory.mjs'
import {openComposeEntry} from './compose-entry.mjs'

// Expected bytes from the accepted Entry, Host R7, attached guard and
// lifecycle manifests. The remaining pins match accepted Entry R3.
const expectedFiles=Object.freeze({
  'claim-ledger.mjs':'7C923CC21536EC8E875ABF65665AB5D85506A035D53D16A320474A210DA38FDE',
  'compose-attached-guard.mjs':'BA3EB3483E8C9A2927F0CCFBC33AC744358C02F7D265C0AB1D693C3005A10717',
  'compose-backend.mjs':'EC6B5BA20AE1F07DC4396840C32A1A1302B8C45775A3995B2DF9DE844CEE2626',
  'compose-composition.mjs':'86C9B09891CA3B695503C5D7FD43A7D7B85975B7A27A529A2214F3BA6C53DFD0',
  'compose-custody.mjs':'93B1FBC27FD8049849DFF8E37D06596A31DAD748FC95966AE491E1B95C1E706C',
  'compose-entry.mjs':'E90584413FD8FCDCD0E97196C00369097C9311EC19E969C2100038FF004D5B7A',
  'compose-handoff.mjs':'73263CA3A0918D7F3B999C79E6C74A40A94449053039D631D3E9B4F6F75BC100',
  'compose-host.mjs':'1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE',
  'compose-identity.mjs':'561F9D907D86BEFF17942C768813B95BB3F031661BFFFB5BAFF385C627F168C3',
  'compose-isolation.mjs':'90B314A4A5A5F937DB76617C95CA667F8EAE6B7DB9F545069A441450C1CF26B3',
  'compose-lifecycle.mjs':'7DCCE2B85B5537A5373F322F649D612088C98B1C306A52839B5F16A1858FC380',
  'storage.mjs':'118F92A68775289A32D3ED55AA96DED1953D858EADE6F62E2FD9A9A9AEA2F50E'
})
const profilePin='7AF56A48F4B0348D7C19FFB1E6C14B962700B779FD36899D345FA4B961229EA2'
const digest=bytes=>createHash('sha256').update(bytes).digest('hex').toUpperCase()
const directory=new URL('.',import.meta.url)

function stagedFile(name){
  assert.ok(Object.hasOwn(expectedFiles,name) || name==='compose/home.json')
  if(name==='compose/home.json'){
    const parent=lstatSync(new URL('./compose',directory))
    assert.ok(parent.isDirectory() && !parent.isSymbolicLink())
  }
  const url=new URL(name,directory)
  const metadata=lstatSync(url)
  assert.ok(metadata.isFile() && !metadata.isSymbolicLink() && metadata.nlink===1)
  return readFileSync(url)
}

test('retains the accepted Entry variant, profile and runtime pins',()=>{
  assert.equal(inventory.variant,'compose-windows-host/v2')
  assert.equal(inventory.profileDigest,profilePin)
  assert.deepEqual(inventory.runtimes,{
    '22.20.0':'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
    '22.22.2':'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
  })
  assert.ok(Object.isFrozen(inventory) && Object.isFrozen(inventory.runtimes))
})

test('pins precisely the twelve approved JS sources',()=>{
  assert.ok(Object.isFrozen(inventory.files))
  assert.deepEqual(inventory.files,expectedFiles)
  assert.equal(Object.keys(inventory.files).length,12)
})

test('every staged module and the separately pinned home profile match their bytes',()=>{
  for(const [name,hash] of Object.entries(expectedFiles)){
    assert.equal(digest(stagedFile(name)),hash,name)
  }
  assert.equal(digest(stagedFile('compose/home.json')),profilePin)
})

test('local source imports close over the pinned Entry graph',()=>{
  const seen=new Set()
  const pending=['compose-entry.mjs']
  while(pending.length){
    const name=pending.pop()
    if(seen.has(name))continue
    seen.add(name)
    // The outer package seal pins the inventory itself.
    if(name==='compose-inventory.mjs')continue
    assert.ok(Object.hasOwn(expectedFiles,name),name)
    const source=stagedFile(name)
    assert.equal(digest(source),expectedFiles[name],name)
    for(const line of source.toString('utf8').split(/\r?\n/)){
      if(!/^\s*import\s|^\s*export\s.*\bfrom\b|\bimport\(/.test(line))continue
      const match=line.match(/(?:\bfrom\s+|\bimport\(\s*)'([^']+)'/)
      assert.ok(match,'unsupported import in '+name)
      const specifier=match[1]
      if(specifier.startsWith('./'))pending.push(specifier.slice(2))
      else assert.ok(specifier.startsWith('node:'),specifier)
    }
  }
  assert.ok(seen.delete('compose-inventory.mjs'))
  assert.deepEqual([...seen].sort(),Object.keys(expectedFiles).sort())
})

const oldHost='5DECEE0359A80C5B988E990720EB27D60B61260D1AAC321D79842509CBBBD264'

test('the frozen inventory cannot be relabeled with the stale Host pin',()=>{
  assert.equal(Reflect.set(inventory.files,'compose-host.mjs',oldHost),false)
  assert.equal(Reflect.defineProperty(inventory,'files',{value:{}}),false)
  assert.equal(inventory.files['compose-host.mjs'],expectedFiles['compose-host.mjs'])
})

function inspectProbe(files){
  const freeze=Object.freeze
  const {signal}=new AbortController()
  const provider=freeze({})
  const identity=freeze({profile:'opencode-go',generation:7})
  const plan=freeze({profile:'opencode-go',trust:'synthetic',backend:'compose',executable:false,expires:100})
  const policy=freeze({identity,plan,signal,issued:10,expires:90})
  const registration=freeze({provider,policy,variant:inventory.variant})
  let observations=0
  const source=freeze({
    provider,policy,registration,signal,
    inspect(){
      observations++
      // A valid first view reaches the original Entry's pre-load recheck.
      // End that control before any Host import.
      if(observations!==1)throw Error('offline inspection control')
      return freeze({variant:inventory.variant,profile:'opencode-go',platform:'win32',arch:'x64',
        target:'linux/amd64',network:'none',profileDigest:inventory.profileDigest,acp:'stdio',
        inference:'host-mediated',delivery:'compose-stdio/v1',authenticated:true,signed:true,
        approved:true,exclusive:true,immutable:true,continuous:true,included:true,legacyFenced:true,
        fallback:false,service:false,directNetwork:false,identity,provider,policy,registration,
        generation:7,now:50,issued:10,expires:80,files,runtime:'22.20.0',
        binary:inventory.runtimes['22.20.0']})
    }
  })
  return {source,observations:()=>observations}
}

test('the actual Entry refuses the stale Host pin before another observation',async()=>{
  const stale=inspectProbe(Object.freeze({...inventory.files,'compose-host.mjs':oldHost}))
  const accepted=inspectProbe(inventory.files)
  assert.deepEqual(await openComposeEntry(stale.source).run(),{state:'held',executable:false})
  assert.equal(stale.observations(),1)
  assert.deepEqual(await openComposeEntry(accepted.source).run(),{state:'held',executable:false})
  assert.equal(accepted.observations(),2)
})
