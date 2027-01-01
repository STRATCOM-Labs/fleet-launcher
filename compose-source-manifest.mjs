// An offline source inventory verifier for the reviewed native and Compose assembly.
// It accepts only the complete reviewed set and carries no deployment authority.
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { isProxy } from 'node:util/types';

// Each row is an exact reviewed path, SHA-256 digest and byte length.
const corePins = [
  [".gitattributes","705FD4D6451A31D36B3DF7DE96F83F30AC976C9B4A6D1E51671D8E2F33E2D0DA",8],
  [".github/workflows/ci.yml","CF4AA5C8C84B28B61C06EA3F1DAC3957C03297ED7B76147F7839186C03F053D3",1160],
  ["BOOTSTRAP.md","A7187FC0F47043E50CA617AB3E8E80FE1F230D215D61221D2295757A738D714A",135202],
  ["README.md","8B99D659336808A80D048F2DD90F20BD0182AB4BE81D9CE8F83CFDF750FDB04A",49627],
  ["RELEASE.md","10E778C2CDB79EC2BCCEDB6499E8091D69142D8BFEF6B2CC0C5ACBD17EA5E41C",11030],
  ["WindowsEntry.cs","A19AE6DD2BAAB840068F0149010620EEAE3255B4B31028F1CE770D49CCAAEE2A",67992],
  ["WindowsOperator.cs","00C3D4468BA6862CAD271949A6A6798931D3BB6BF2D2EFA0F09D087A02CF3408",23421],
  ["WindowsSigner.cs","670449D7C9652ADF00BC9A30CB70E4CC0EDEC5576C517117B0B3A65264355CC6",5213],
  ["WindowsSupervisor.Tests.cs","EF2EB7FFC8DC2A99DB701C870A2B909AAA4127A4711DE73DBAD8405323056743",21724],
  ["WindowsSupervisor.cs","3D33DBB8443B8C3D2B51988F6F8DA92A52FD13265161651B9D1AACE7555EDCE0",29183],
  ["authority.mjs","F4B25D1082002D3B4055AF514CCE01730B03ADBA5A7642844B7E7E96050811C9",31850],
  ["authority.test.mjs","3F93C973D1A4B69906756906069D831E1382615DDD499114DEDB7E90C0CCDCF0",45932],
  ["bootstrap-profile.mjs","581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75",11082],
  ["bootstrap-profile.test.mjs","3616EACBDBF01CA8083567DB4350345F8C14153E016E4B016993E9CA76ADEB9F",16163],
  ["built-in-operator.mjs","4721365AA6145B3C17AD60644F36A58D961A19A8CD476F6309B973A6F227AA6E",22004],
  ["built-in-operator.test.mjs","0F90CAE486A76BB0C2B4DD2F79C708DE7980B6E91487CCAD207E1EAD6B39C91E",25424],
  ["claim-ledger.mjs","7C923CC21536EC8E875ABF65665AB5D85506A035D53D16A320474A210DA38FDE",9798],
  ["claim-ledger.test.mjs","C6F17FC290998FFB5668D453D7B68FC120679A541AC6F5A25B7E556BFE1F11B5",15629],
  ["compose-backend.mjs","EC6B5BA20AE1F07DC4396840C32A1A1302B8C45775A3995B2DF9DE844CEE2626",10351],
  ["compose-backend.test.mjs","911721FC1D0507D56517C8F82EEC3D6A97D2FAB2A6BCFF3227E8CFCAF304F0A9",13699],
  ["compose/home.json","7AF56A48F4B0348D7C19FFB1E6C14B962700B779FD36899D345FA4B961229EA2",794],
  ["compose/work.json","A9352691F83B4900478263444AB13B261E1E76283FAD56931F82C9D388850F3F",549],
  ["delivery.mjs","EC4F86EEB176E85F5F060AE091C41905F6532D360E611DEB90CDE5B588827B33",16015],
  ["delivery.test.mjs","C25DD606576BDA05EAC900F3C731D79E77C22953E68CE36EB378EA639ED691BD",24561],
  ["enrollment.mjs","071D0718759F77D738D3BDBDFB99693D65D3E4FA412C320E260DD020FF18813F",10244],
  ["enrollment.test.mjs","BDDACC3745B0AA0CAEB6880B2195224FB8C40B66FB4073D7E38A5697D1F07D91",8878],
  ["fleet-scheduler.mjs","3AF3341A7E341B47D02F19EF24C47B037B2484EA0FCEADD69D536C55E298029F",33282],
  ["fleet-scheduler.test.mjs","C9B6247D8489A82B290AC212EC0B518A5002B240C735EC87E1F0ABA5E013384C",27549],
  ["fleet.mjs","A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398",47408],
  ["fleet.test.mjs","DC801B3043980A7298FC39A6BF27927AAFC31F7D44C8CAC0A3A8235F9D88078F",105498],
  ["github-app.mjs","C37EA34EA352EE981EC05B725316D461DCC5525EC0934C1C66E4DF927D73632B",6754],
  ["github-app.test.mjs","1DB5A9CCB9C53175F10FB2CA21A0B6E6CC6707FBE82CEB1FF7FBAB3D6FB4746F",5765],
  ["isolation.test.mjs","4CE8546AB3624EC8C0BA22D376CAE1057B71B4CD4951B444F53CCAD548475993",13522],
  ["native-host.mjs","3FF09E6176AD9B8DAB755FD5CE6C8ADE4B3BFCE91131FADEC43B4BADA7659C92",103637],
  ["native-host.test.mjs","3CE993795E82DDA50D34C22ECF9D0B1118CEC2ACC61E224F35540EB2687CB6A9",101086],
  ["native-observation.mjs","ED0D5F6EBB81DBBBBDED8EEF60851D70E68CE843FBD07D6B39B7B3C3A5DD631B",4032],
  ["native-observation.test.mjs","445653A2C5E16E23E84C89ED2D379BBB928D7F60CB68CECC8782647F7207E624",4514],
  ["native-pull.mjs","99CCB3E4744E0F9AB0CAEBCCC9995BC21C4EA51C156D72889CB3D3F20E4A9DC1",14267],
  ["native-pull.test.mjs","0B60F61A8115A5EB80D4C912D6323D79A54BB91EE2C4DE65EC198CDFC29D3415",35280],
  ["operator-authority.mjs","EFDFEB3880B814CB4796FD55799198607AFA395605330AFFFAEFA85CDAE1CBFA",34215],
  ["operator-authority.test.mjs","5E5D968B14941F68AE6D9A27439C7E2FF68A1D35CEAAE30B50439B20297D59EA",30181],
  ["operator-entry.mjs","DEECAE484F77791A398B31D15EFD2C88B61F962D5F766FA12DBA9680C6E120CD",25580],
  ["operator-entry.test.mjs","DA663D353B14AB5EF7C0111326E63262A4EA1D95CAD182C4F0259E8F1403B82D",73729],
  ["operator-host.mjs","C3EC03376160F73AE6436AF86317A7D51AF52A4A52F8C5C15DEB2F72B669181C",14630],
  ["operator-host.test.mjs","1BC725711B65212C2ABE01DC18988B2748EE0C934B51E91D613FD9B86793323F",17334],
  ["operator-issues.mjs","2050B0F8378CCFCD4A7C4F56A022A38C173E8C7019E03D0FB282D6BD9FB85CA9",14797],
  ["operator-issues.test.mjs","BAA3683A14AC6CCD7BC6A434678B992280B5AB39C0C9A8751E4D652AAAF298AD",17546],
  ["operator.mjs","9A39D0CF62CF2D1A6A8079277D38E88410982CCC41E2A7F2B2FC0B5341FFF21C",29215],
  ["operator.test.mjs","9364339D4C9DEAB4257B6F6F703AC12F40FD2B4BBADB6D57625D4345602AC278",32238],
  ["package.json","883CC8D0DD2929FD609B9752C9F66B716ED84BB819B07A1F0E876161779213B0",2299],
  ["queue.mjs","2EC7D5D9545A06D676B222B2C4C768841B07D9C2F3F40D9F48A9EF84192A28A5",10043],
  ["queue.test.mjs","601C8B57B457B47A450AFB30B2B7A5012E503D0DD3E870E52DEFD887CC5E3403",21163],
  ["release.mjs","5FC1580668223ACD139713DFF6218255C73CFF08BE367D289B81CFCDDF537FF9",11684],
  ["release.test.mjs","0C5F833C04A07C6811A4F78278DB1415302181B0B1681CA9BD512851C0EBC069",18932],
  ["standalone.mjs","7E1AE15763E252286080AFB00C075CB2FBD3AA0AD1681B2FB801A6471E8E1A40",36066],
  ["standalone.test.mjs","C8D053EED190F20360DB346087BF4A8AC7C652EE1692A8005777E80385D31BEF",39710],
  ["storage.mjs","118F92A68775289A32D3ED55AA96DED1953D858EADE6F62E2FD9A9A9AEA2F50E",13210],
  ["storage.test.mjs","4C628C155EA079496F5DE06282AB9466C08BC8EDAB67E5F22AF0C0C44AA88DE8",11370],
];

const composePins = [
  ["bootstrap-import.mjs","D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12",10781],
  ["compose-access.mjs","9D77922E26DB7D5225CE7D424C689FA8A47A88DA7CE58DC0499E3D567C080E87",11657],
  ["compose-attached-guard.mjs","BA3EB3483E8C9A2927F0CCFBC33AC744358C02F7D265C0AB1D693C3005A10717",11772],
  ["compose-boundary.mjs","75F3E7A0693DE74995065CC272FFA2EB23A863064C8D2BDBE846B9836404A1F6",24620],
  ["compose-cli.mjs","D1D8F6A17C0F5C0C3F28A25F075CD06BCF7CD7D13C7B50FB09F60C3A348F5447",2105],
  ["compose-command.mjs","EE002FB8E778FF9EEB99D4DCB5EF0CE03E484EF51CD7EC252A06811A711110AD",8983],
  ["compose-composition.mjs","86C9B09891CA3B695503C5D7FD43A7D7B85975B7A27A529A2214F3BA6C53DFD0",10941],
  ["compose-custody.mjs","93B1FBC27FD8049849DFF8E37D06596A31DAD748FC95966AE491E1B95C1E706C",7216],
  ["compose-entry.mjs","E90584413FD8FCDCD0E97196C00369097C9311EC19E969C2100038FF004D5B7A",4965],
  ["compose-go-provider.mjs","63466546700DECCDD3A8D41B0FC915AAF2DF90703ACEAB4C89107E1CCADBB18C",16461],
  ["compose-handoff.mjs","73263CA3A0918D7F3B999C79E6C74A40A94449053039D631D3E9B4F6F75BC100",23121],
  ["compose-host.mjs","1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE",31672],
  ["compose-identity.mjs","561F9D907D86BEFF17942C768813B95BB3F031661BFFFB5BAFF385C627F168C3",5644],
  ["compose-inventory.mjs","2F58D1495487EC52833D7D76C676A81742A5BA44D56020F0F99C8F2EFC50F43C",1668],
  ["compose-isolation.mjs","90B314A4A5A5F937DB76617C95CA667F8EAE6B7DB9F545069A441450C1CF26B3",15558],
  ["compose-lifecycle.mjs","7DCCE2B85B5537A5373F322F649D612088C98B1C306A52839B5F16A1858FC380",16467],
  ["compose-mediation.mjs","3047534AAE7CE1ED9DBFCEF024D1FBF5EE57216F2BF0EDC59262D55430092202",12281],
  ["compose-operator.mjs","83B2AE4530982D9BE4B145169FD5F68B5F9A3B54647250A15A0A941799987F2D",13290],
  ["compose-transport.mjs","1384A1C763967D3666B778284C3242250595658099C9ECC92CA2752D99F1EC8C",9396],
];

const projection = Object.freeze([
  "BOOTSTRAP.md",
  "claim-ledger.mjs",
  "compose-attached-guard.mjs",
  "compose-backend.mjs",
  "compose-composition.mjs",
  "compose-custody.mjs",
  "compose-entry.mjs",
  "compose-handoff.mjs",
  "compose-host.mjs",
  "compose-identity.mjs",
  "compose-inventory.mjs",
  "compose-isolation.mjs",
  "compose-lifecycle.mjs",
  "compose/home.json",
  "storage.mjs",
]);

const pins = new Map([...corePins, ...composePins].map(([name, sha256, size]) => [
  name, { sha256, size, encodedLength: 4 * Math.ceil(size / 3) }
]));
const ordered = Object.freeze([...pins.keys()].sort());

export const composeSourceMembers = Object.freeze({
  core: Object.freeze(corePins.map(([name]) => name)),
  compose: Object.freeze(composePins.map(([name]) => name)),
  projection
});

const digest = value => createHash('sha256').update(value).digest('hex').toUpperCase();
const checksumLines = names => names.map(name => pins.get(name).sha256.toLowerCase() + '  ' + name + '\n').join('');
const sha256sums = checksumLines(ordered);
const closureMembers = ['compose-entry.mjs', 'compose-inventory.mjs', 'compose-host.mjs'];
const closureDigest = digest(JSON.stringify([
  'compose-windows-host/v2',
  'compose-entry.mjs',
  ...closureMembers.map(name => pins.get(name).sha256.toLowerCase())
]) + '\n');

const verified = Object.freeze({
  state: 'verified',
  executable: false,
  sha256sums,
  manifestDigest: digest(sha256sums),
  coreDigest: digest(checksumLines(composeSourceMembers.core)),
  composeDigest: digest(checksumLines(composeSourceMembers.compose)),
  projectionDigest: digest(checksumLines(projection)),
  closureDigest
});
const held = Object.freeze({ state: 'held', executable: false });

function ownValue(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  if (descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value')) {
    return descriptor.value;
  }
}

// The caller reads the isolated, verified staging directory and supplies
// projection-style rows of { name, base64 }. No path is opened by this verifier.
export function verifyComposeSourceManifest(members) {
  if (isProxy(members) || !Array.isArray(members) || members.length !== pins.size ||
      Reflect.ownKeys(members).length !== pins.size + 1) return held;

  const seen = new Set();
  for (let index = 0; index < members.length; index++) {
    const row = ownValue(members, index);
    if (!row || typeof row !== 'object' || isProxy(row) ||
        Object.getPrototypeOf(row) !== Object.prototype || Reflect.ownKeys(row).length !== 2) return held;

    const name = ownValue(row, 'name');
    const base64 = ownValue(row, 'base64');
    const expected = pins.get(name);
    if (!expected || seen.has(name) || typeof base64 !== 'string' ||
        base64.length !== expected.encodedLength) return held;

    const content = Buffer.from(base64, 'base64');
    if (content.length !== expected.size || content.toString('base64') !== base64 ||
        digest(content) !== expected.sha256) return held;

    seen.add(name);
  }
  return verified;
}
