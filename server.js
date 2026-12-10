const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {openStore} = require('./src/store');
const {bcrypt,issueToken,publicUser,HttpError,authenticate,authorize} = require('./src/auth');
const {db,secret,save} = openStore(process.env.DATA_DIR || path.join(__dirname,'data'));
const adminOnly=authorize('admin');
const fail=(status,message)=>{throw new HttpError(status,message);};
const clean=v=>typeof v==='string'?v.trim():'';
function send(res,status,data) {res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data));}
async function body(req) {
  if (!/^application\/json(?:;|$)/i.test(req.headers['content-type']||'')) fail(400,'Content-Type must be application/json');
  const chunks=[]; let size=0;
  for await(const chunk of req){size+=chunk.length;if(size>65536) fail(413,'Request too large');chunks.push(chunk);}
  let obj;try{obj=JSON.parse(Buffer.concat(chunks).toString());}catch{fail(400,'Invalid JSON');}
  if(!obj || typeof obj!=='object' || Array.isArray(obj)) fail(400,'JSON object required');return obj;
}
const emailValid=e=>e.length<=254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
function productData(b){
  const name=clean(b.name),category=clean(b.category),description=clean(b.description),price=b.price;
  if(!name||name.length>100||!category||category.length>60||description.length>500||typeof price!=='number'||!Number.isFinite(price)||price<=0||price>1e9) fail(422,'Valid name, category and positive numeric price are required');
  return {name,category,price,description};
}
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const staticFiles={'/':['index.html','text/html'], '/style.css':['style.css','text/css'], '/app.js':['app.js','text/javascript']};
const server=http.createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
  try{
    const url=new URL(req.url,'http://localhost'), p=url.pathname, m=req.method;
    if(m==='GET'&&staticFiles[p]){const [file,type]=staticFiles[p];res.writeHead(200,{'Content-Type':type+'; charset=utf-8'});return res.end(fs.readFileSync(path.join(__dirname,'public',file)));}
    if(m==='POST'&&p==='/api/register'){
      const b=await body(req),name=clean(b.name),email=clean(b.email).toLowerCase(),password=b.password;
      if(!name||name.length>100||!emailValid(email)||typeof password!=='string'||password.length<8||Buffer.byteLength(password)>72) fail(400,'Name, valid email and password (8+ characters, max 72 bytes) are required');
      if(b.role!==undefined&&!['customer','admin'].includes(b.role)) fail(400,'Unknown role');
      if(b.role==='admin') fail(403,'Public registration cannot assign admin role');
      if(db.users.some(u=>u.email===email)) fail(409,'Email already registered');
      const user={id:crypto.randomUUID(),name,email,passwordHash:bcrypt.hashSync(password,10),role:'customer'};
      db.users.push(user);save();return send(res,201,{message:'User registered',user:publicUser(user)});
    }
    if(m==='POST'&&p==='/api/login'){
      const b=await body(req),email=clean(b.email).toLowerCase(),password=b.password;
      if(!email||typeof password!=='string'||!password) fail(400,'Email and password required');
      const user=db.users.find(u=>u.email===email);
      if(!user||Buffer.byteLength(password)>72||!bcrypt.compareSync(password,user.passwordHash)) fail(401,'Invalid email or password');
      return send(res,200,{message:'Login successful',token:issueToken(user,secret),user:publicUser(user)});
    }
    if(m==='GET'&&p==='/api/profile'){authenticate(req,db,secret);return send(res,200,{user:req.user});}
    if(m==='GET'&&p==='/api/products') return send(res,200,{products:db.products});
    if(m==='POST'&&p==='/api/products'){
      authenticate(req,db,secret);adminOnly(req);const fields=productData(await body(req));
      const product={id:crypto.randomUUID(),...fields};db.products.push(product);save();return send(res,201,{message:'Product created',product});
    }
    const match=/^\/api\/products\/([^/]+)$/.exec(p);
    if(match&&['GET','PUT','DELETE'].includes(m)){
      if(m!=='GET'){authenticate(req,db,secret);adminOnly(req);}
      const id=match[1];if(!uuid.test(id)) fail(400,'Invalid product ID');
      const fields=m==='PUT'?productData(await body(req)):null;
      const i=db.products.findIndex(x=>x.id===id);if(i===-1) fail(404,'Product not found');
      if(m==='GET') return send(res,200,{product:db.products[i]});
      if(m==='PUT'){db.products[i]={id,...fields};save();return send(res,200,{message:'Product updated',product:db.products[i]});}
      db.products.splice(i,1);save();return send(res,200,{message:'Product deleted',id});
    }
    fail(404,'Route not found');
  }catch(e){if(!res.headersSent&&!res.destroyed){if(!e.status)console.error(e);send(res,e.status||500,{error:e.status?e.message:'Internal server error'});}}
});
server.listen(Number(process.env.PORT||3000),'127.0.0.1',()=>console.log(`TechStore: http://localhost:${server.address().port}`));
