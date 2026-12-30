import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { unzipSync, zipSync } from 'fflate';

const [mode, destination, ...extra] = process.argv.slice(2);
if (!['manifest','pack'].includes(mode) || Boolean(destination)!==(mode==='pack') || extra.length)
  throw Error('Use npm run release:manifest or npm run release:pack -- <new-directory>');

const hash = buf => createHash('sha256').update(buf).digest('hex');
const sums = files => Buffer.from(Object.keys(files).sort().map(k=>hash(files[k])+'  '+k+'\n').join(''));
const git = (...args) => execFileSync('git',args,{encoding:'utf8'});
const file = path => {
  if (!lstatSync(path).isFile()) throw Error('Not a regular file: '+path);
  return readFileSync(path);
};
const json = path => JSON.parse(file(path).toString('utf8'));
const pkg = json('package.json');
if (pkg.name!=='dotbridge' || !/^\d+\.\d+\.\d+$/u.test(pkg.version)) throw Error('Check the release version');
const paths = git('ls-files','--cached','-z').split('\0').filter(Boolean);
const files = Object.create(null);
for (const path of paths) {
  if (path==='SHA256SUMS') continue;
  if (!/^(?:\.gitattributes|\.gitignore|LICENSE|[A-Z_]+\.md|package(?:-lock)?\.json|[\w-]+\.mjs|(?:host|offline|src|runtime|test|wechat|relay|scripts)\/[\w./-]+\.m?js|licenses\/[\w.-]+\.txt|docs\/[\w.-]+\.md|docs\/assets\/[\w.-]+\.webp|examples\/[\w.-]+\.example)$/u.test(path))
    throw Error('Review publication path: '+path);
  files[path]=file(path);
}
const source = sums(files);
if (mode==='manifest') {
  writeFileSync('SHA256SUMS',source);
  console.log('Source entries:',Object.keys(files).length);
} else {
  if (!file('SHA256SUMS').equals(source) || git('diff','--name-only') || git('diff','--cached','--name-only'))
    throw Error('Package only a clean, verified source tree');
  const lock = json('package-lock.json');
  const dependencies = Object.keys(pkg.dependencies).sort();
  if (dependencies.join(',')!=='fflate,qrcode-terminal' || Object.keys(lock.packages).length!==dependencies.length+1)
    throw Error('Review runtime dependencies for offline packaging');
  function add(path) {
    if (lstatSync(path).isDirectory()) {
      for (const part of readdirSync(path).sort()) add(path+'/'+part);
    } else files[path]=file(path);
  }
  for (const dep of dependencies) {
    const dir = 'node_modules/'+dep;
    const info = json(dir+'/package.json');
    if (info.name!==dep || info.version!==pkg.dependencies[dep] || info.version!==lock.packages[dir].version)
      throw Error('Runtime dependency mismatch: '+dep);
    for (const name of ['package.json','LICENSE','README.md',...(dep==='fflate'?['esm','lib','umd']:['bin','lib','vendor'])])
      add(dir+'/'+name);
  }
  files.SHA256SUMS=sums(files);
  const entries = Object.fromEntries(Object.keys(files).sort().map(k=>[k,files[k]]));
  const archive=Buffer.from(zipSync(entries,{level:9,mtime:new Date(2000,0,1),os:3,attrs:0o100644<<16}));
  const check=unzipSync(archive);
  if (Object.keys(check).length!==Object.keys(files).length || !Object.keys(files).every(k=>files[k].equals(check[k])))
    throw Error('Full package verification failed');
  const name='dotbridge-v'+pkg.version+'-full.zip';
  const out=resolve(destination);
  mkdirSync(out);
  writeFileSync(join(out,name),archive,{flag:'wx'});
  writeFileSync(join(out,'SHA256SUMS'),sums({[name]:archive}),{flag:'wx'});
  console.log(name, archive.length, 'bytes', hash(archive));
}
