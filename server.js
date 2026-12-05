import express from "express";
import path from "node:path";
import fs from "node:fs";
import crypto from "node:crypto";
import os from "node:os";
import { fileURLToPath } from "node:url";
import multer from "multer";
import archiver from "archiver";
import rateLimit from "express-rate-limit";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT || 5000);
const HOST = process.env.HOST || "0.0.0.0";
const ROOT = path.resolve(process.env.FILE_ROOT || process.cwd());
const USERNAME = process.env.MODX_USERNAME || "MODxVPS";
const PASSWORD = process.env.MODX_PASSWORD || "MODxVPS";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(48).toString("hex");
const COOKIE_SECURE = process.env.COOKIE_SECURE === "1";
const MAX_UPLOAD = Number(process.env.MAX_UPLOAD_MB || 512) * 1024 * 1024;
const sessions = new Map();
const SESSION_TTL = 12 * 60 * 60 * 1000;

fs.mkdirSync(ROOT, { recursive: true });
app.disable("x-powered-by");
app.set("trust proxy", Number(process.env.TRUST_PROXY || 0));
app.use(express.json({ limit: "2mb" }));
app.use((req,res,next) => {
  res.setHeader("X-Content-Type-Options","nosniff");
  res.setHeader("X-Frame-Options","DENY");
  res.setHeader("Referrer-Policy","same-origin");
  res.setHeader("Permissions-Policy","camera=(), microphone=(), geolocation=()");
  next();
});

function parseCookies(header="") {
  return Object.fromEntries(header.split(";").map(v=>v.trim()).filter(Boolean).map(v=>{
    const i=v.indexOf("="); return [v.slice(0,i),decodeURIComponent(v.slice(i+1))];
  }));
}
function tokenHash(token) { return crypto.createHmac("sha256",SESSION_SECRET).update(token).digest("hex"); }
function setSession(res, token) {
  const flags = `Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL/1000}${COOKIE_SECURE?"; Secure":""}`;
  res.setHeader("Set-Cookie",`modx_session=${encodeURIComponent(token)}; ${flags}`);
}
function auth(req,res,next) {
  const token=parseCookies(req.headers.cookie).modx_session;
  if (!token) return res.status(401).json({error:"Authentication required"});
  const key=tokenHash(token), entry=sessions.get(key);
  if (!entry || entry.expires<Date.now()) {
    sessions.delete(key);
    return res.status(401).json({error:"Session expired"});
  }
  entry.expires=Date.now()+SESSION_TTL;
  req.session=entry;
  req.sessionKey=key;
  next();
}
function csrf(req,res,next) {
  const supplied=Buffer.from(String(req.headers["x-csrf-token"]||"")), expected=Buffer.from(req.session?.csrf||"");
  if (!req.session || supplied.length!==expected.length || !crypto.timingSafeEqual(supplied,expected)) {
    return res.status(403).json({error:"Invalid security token"});
  }
  next();
}
function resolveSafe(rel="") {
  if (typeof rel!=="string" || rel.includes("\u0000")) throw Object.assign(new Error("Invalid path"),{status:400});
  const target=path.resolve(ROOT,rel);
  if (target!==ROOT && !target.startsWith(ROOT+path.sep)) throw Object.assign(new Error("Path outside workspace"),{status:403});
  let current=ROOT;
  const parts=path.relative(ROOT,target).split(path.sep).filter(Boolean);
  for (const part of parts) {
    current=path.join(current,part);
    try { if (fs.lstatSync(current).isSymbolicLink()) throw Object.assign(new Error("Symlinks are not accessible"),{status:403}); }
    catch(e) { if(e.code!=="ENOENT") throw e; }
  }
  return target;
}
function safeName(name) {
  if(typeof name!=="string" || !name.trim() || name==="." || name===".." || name.includes("/") || name.includes("\\\\") || name.includes("\\u0000")) throw Object.assign(new Error("Invalid file or folder name"),{status:400});
  return name.trim();
}
function relPosix(p) { return path.relative(ROOT,p).split(path.sep).join("/"); }

app.post("/auth/login",rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false}), (req,res)=>{
  const {username="",password=""}=req.body||{};
  const u=Buffer.from(String(username)), p=Buffer.from(String(password));
  const eu=Buffer.from(USERNAME), ep=Buffer.from(PASSWORD);
  if(u.length!==eu.length || p.length!==ep.length || !crypto.timingSafeEqual(u,eu) || !crypto.timingSafeEqual(p,ep))
    return res.status(401).json({error:"Invalid username or password"});
  const token=crypto.randomBytes(32).toString("hex");
  const csrfToken=crypto.randomBytes(24).toString("hex");
  sessions.set(tokenHash(token),{csrf:csrfToken,expires:Date.now()+SESSION_TTL});
  setSession(res,token);
  res.json({ok:true,csrf:csrfToken});
});
app.get("/auth/session",auth,(req,res)=>res.json({ok:true,csrf:req.session.csrf,root:ROOT}));
app.post("/auth/logout",auth,csrf,(req,res)=>{
  sessions.delete(req.sessionKey);
  res.setHeader("Set-Cookie",`modx_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${COOKIE_SECURE?"; Secure":""}`);
  res.json({ok:true});
});

app.get("/api/list",auth,(req,res)=>{
  try {
    const dir=resolveSafe(req.query.path||"");
    if(!fs.statSync(dir).isDirectory()) return res.status(400).json({error:"Not a directory"});
    const items=fs.readdirSync(dir,{withFileTypes:true}).map(d=>{
      const p=path.join(dir,d.name), st=fs.lstatSync(p);
      if(st.isSymbolicLink()) return null;
      return {name:d.name,path:relPosix(p),type:st.isDirectory()?"folder":"file",size:st.size,modified:Math.floor(st.mtimeMs/1000),extension:path.extname(d.name).toLowerCase()};
    }).filter(Boolean).sort((a,b)=>(a.type===b.type? a.name.localeCompare(b.name):a.type==="folder"?-1:1));
    return res.json({path:relPosix(dir),parent:dir===ROOT?null:relPosix(path.dirname(dir)),items});
  } catch(e){res.status(e.status||404).json({error:e.message||"Directory not found"});}
});
app.post("/api/mkdir",auth,csrf,(req,res)=>{
  try {const name=safeName(req.body.name), dir=resolveSafe(req.body.path||""), target=path.join(dir,name); if(!target.startsWith(ROOT+path.sep)) throw Error("Invalid path"); fs.mkdirSync(target);res.json({ok:true});}
  catch(e){res.status(e.code==="EEXIST"?409:e.status||400).json({error:e.message});}
});
app.post("/api/create",auth,csrf,(req,res)=>{
  try {const name=safeName(req.body.name), dir=resolveSafe(req.body.path||""), target=path.join(dir,name); if(!target.startsWith(ROOT+path.sep)) throw Error("Invalid path");fs.writeFileSync(target,String(req.body.content||""),{flag:"wx"});res.json({ok:true});}
  catch(e){res.status(e.code==="EEXIST"?409:e.status||400).json({error:e.message});}
});
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:MAX_UPLOAD,files:50}});
app.post("/api/upload",auth,csrf,upload.array("files",50),(req,res)=>{
  try {
    const dir=resolveSafe(req.body.path||"");
    if(!fs.statSync(dir).isDirectory()) return res.status(400).json({error:"Upload target is not a folder"});
    const names=[];
    for(const file of req.files||[]) {
      const name=safeName(path.basename(file.originalname));
      const target=path.join(dir,name);
      if(!target.startsWith(ROOT+path.sep)) throw Error("Invalid path");
      fs.writeFileSync(target,file.buffer,{flag:"wx"}); names.push(name);
    }
    res.json({ok:true,saved:names});
  } catch(e){res.status(e.code==="EEXIST"?409:e.status||400).json({error:e.message});}
});
app.get("/api/download",auth,(req,res)=>{
  try {const p=resolveSafe(req.query.path||"");if(!fs.statSync(p).isFile())return res.status(400).json({error:"Not a file"});res.download(p,path.basename(p));}
  catch(e){res.status(e.status||404).json({error:e.message});}
});
app.get("/api/preview",auth,(req,res)=>{
  try {const p=resolveSafe(req.query.path||""),st=fs.statSync(p);if(!st.isFile())return res.status(400).json({error:"Not a file"});if(st.size>1024*1024)return res.status(413).json({error:"Preview limit is 1 MB"});const content=fs.readFileSync(p,"utf8");if(content.includes("\uFFFD"))return res.status(415).json({error:"Binary files cannot be edited"});res.json({name:path.basename(p),content});}
  catch(e){res.status(e.status||404).json({error:e.message});}
});
app.post("/api/save",auth,csrf,(req,res)=>{
  try {const p=resolveSafe(req.body.path||""),st=fs.statSync(p);if(!st.isFile()||st.size>1024*1024)return res.status(413).json({error:"File cannot be edited or exceeds 1 MB"});fs.writeFileSync(p,String(req.body.content??""),"utf8");res.json({ok:true});}
  catch(e){res.status(e.status||404).json({error:e.message});}
});
app.post("/api/rename",auth,csrf,(req,res)=>{
  try {const old=resolveSafe(req.body.path||""),name=safeName(req.body.name),target=path.join(path.dirname(old),name);if(old===ROOT||!target.startsWith(ROOT+path.sep))throw Error("Invalid path");fs.renameSync(old,target);res.json({ok:true});}
  catch(e){res.status(e.code==="EEXIST"?409:e.status||400).json({error:e.message});}
});
app.post("/api/delete",auth,csrf,(req,res)=>{
  try {const p=resolveSafe(req.body.path||"");if(p===ROOT)throw Object.assign(new Error("Cannot delete workspace root"),{status:403});fs.rmSync(p,{recursive:true,force:false});res.json({ok:true});}
  catch(e){res.status(e.status||404).json({error:e.message});}
});
app.get("/backup",auth,(req,res)=>{
  res.setHeader("Content-Type","application/zip");
  res.setHeader("Content-Disposition",'attachment; filename="MODx-VPS-Backup.zip"');
  const archive=archiver("zip",{zlib:{level:5}});
  archive.on("warning",err=>{if(err.code!=="ENOENT")res.destroy(err);});
  archive.on("error",err=>res.destroy(err));
  archive.pipe(res);
  archive.glob("**/*",{cwd:ROOT,dot:true,ignore:[".git/**","node_modules/**","dist/**",".venv/**","venv/**","**/__pycache__/**"]},{follow:false});
  archive.finalize();
});

const dist=path.join(__dirname,"dist");
if(fs.existsSync(dist)) {
  app.use(express.static(dist,{index:false, dotfiles:"deny"}));
  app.get("*",(req,res)=>res.sendFile(path.join(dist,"index.html")));
} else {
  app.get("/",(_req,res)=>res.status(503).send("Frontend is not built. Run npm install && npm run build."));
}
app.use((err,req,res,next)=>{console.error(err);if(res.headersSent)return next(err);res.status(err.status||500).json({error:err.message||"Server error"});});
setInterval(()=>{const now=Date.now();for(const [k,v] of sessions)if(v.expires<now)sessions.delete(k);},30*60*1000).unref();
app.listen(PORT,HOST,()=>console.log(`MODx VPS Manager running at http://${HOST}:${PORT}\nWorkspace: ${ROOT}\nTemp directory: ${os.tmpdir()}`));