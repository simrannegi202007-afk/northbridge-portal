require('dotenv').config();
const express=require('express'),{Pool}=require('pg'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),
crypto=require('crypto'),rate=require('express-rate-limit'),fs=require('fs');
const db=new Pool({connectionString:process.env.DATABASE_URL}),S=process.env.JWT_SECRET,app=express();
app.use(express.json());app.use(express.static('public'));
const q=(t,p)=>db.query(t,p).then(r=>r.rows);
const log=(req,u,action,status='success')=>q('insert into audit_logs(user_id,email,role,action,status,ip,ua) values($1,$2,$3,$4,$5,$6,$7)',
 [u?.id||null,u?.email||req.body?.email||null,u?.role||null,action,status,req.ip,req.get('user-agent')]).catch(console.error);
const wrap=f=>(req,res,next)=>f(req,res,next).catch(x=>{console.error(x);res.status(500).json({error:'Server error'})});
const ROLES=['admin','researcher','ops'],RO=['researcher','ops'];

// --- middleware: authentication + RBAC
const auth=wrap(async(req,res,next)=>{
 try{const p=jwt.verify((req.headers.authorization||'').slice(7),S);
  const[u]=await q('select u.* from sessions s join users u on u.id=s.user_id where s.jti=$1 and s.expires>now() and u.is_active',[p.jti]);
  if(!u)throw 0;req.user=u;req.jti=p.jti;next()}
 catch{res.status(401).json({error:'Session expired. Sign in again.'})}});
const allow=(...r)=>(req,res,next)=>r.includes(req.user.role)?next():
 (log(req,req.user,`denied ${req.method} ${req.path}`,'fail'),res.status(403).json({error:'Your role cannot do this'}));
const A=allow('admin'),W=allow('admin','researcher');

// --- auth
const lim=rate({windowMs:15*60e3,max:40});
app.post('/api/register',lim,wrap(async(req,res)=>{
 const{name,email,password,role,code}=req.body;
 if(!name||!/^\S+@\S+\.\S+$/.test(email||'')||(password||'').length<8||!ROLES.includes(role))
  return res.status(400).json({error:'Enter a name, valid email, 8+ character password and a role'});
 if(role==='admin'&&code!==process.env.ADMIN_CODE)return res.status(403).json({error:'Invalid admin invite code'});
 try{const[u]=await q('insert into users(name,email,password_hash,role) values($1,$2,$3,$4) returning id,email,role',
  [name,email.toLowerCase(),await bcrypt.hash(password,10),role]);await log(req,u,'register');res.json({ok:true})}
 catch{res.status(409).json({error:'Email already registered'})}}));

app.post('/api/login',lim,wrap(async(req,res)=>{
 const[u]=await q('select * from users where email=$1',[(req.body.email||'').toLowerCase()]);
 if(u&&u.locked_until&&u.locked_until>new Date()){await log(req,u,'login','locked');return res.status(423).json({error:'Account locked for 15 minutes after repeated failures'})}
 if(!u||!u.is_active||!await bcrypt.compare(req.body.password||'',u.password_hash)){
  if(u)await q("update users set failed=failed+1,locked_until=case when failed>=4 then now()+interval '15 minutes' end where id=$1",[u.id]);
  await log(req,u,'login','fail');return res.status(401).json({error:'Incorrect email or password'})}
 await q('update users set failed=0,locked_until=null where id=$1',[u.id]);
 const jti=crypto.randomUUID();await q("insert into sessions values($1,$2,now()+interval '1 hour')",[jti,u.id]);
 await log(req,u,'login');
 res.json({token:jwt.sign({jti},S,{expiresIn:'1h'}),user:{id:u.id,name:u.name,email:u.email,role:u.role}})}));

app.post('/api/logout',auth,wrap(async(req,res)=>{
 await q('delete from sessions where jti=$1',[req.jti]);await log(req,req.user,'logout');res.json({ok:true})}));
app.get('/api/me',auth,(req,res)=>{const{id,name,email,role}=req.user;res.json({id,name,email,role})});

// --- users: admin only, on researcher/ops accounts (delete = soft)
app.get('/api/users',auth,A,wrap(async(req,res)=>res.json(await q("select id,name,email,role,is_active from users where role<>'admin' order by id"))));
app.post('/api/users',auth,A,wrap(async(req,res)=>{
 const{name,email,password,role}=req.body;
 if(!name||!email||(password||'').length<8||!RO.includes(role))return res.status(400).json({error:'Invalid user details'});
 try{const[u]=await q('insert into users(name,email,password_hash,role) values($1,$2,$3,$4) returning id',[name,email.toLowerCase(),await bcrypt.hash(password,10),role]);
  await log(req,req.user,'user_create #'+u.id);res.json(u)}catch{res.status(409).json({error:'Email already exists'})}}));
app.put('/api/users/:id',auth,A,wrap(async(req,res)=>{
 const{name,role,is_active,password}=req.body;
 if(role&&!RO.includes(role))return res.status(400).json({error:'Invalid role'});
 const r=await q("update users set name=coalesce($1,name),role=coalesce($2,role),is_active=coalesce($3,is_active),password_hash=coalesce($4,password_hash),failed=0,locked_until=null where id=$5 and role<>'admin' returning id",
  [name,role,is_active,password?await bcrypt.hash(password,10):null,req.params.id]);
 if(!r.length)return res.status(404).json({error:'User not found'});
 if(is_active===false)await q('delete from sessions where user_id=$1',[req.params.id]);
 await log(req,req.user,'user_update #'+req.params.id);res.json({ok:true})}));
app.delete('/api/users/:id',auth,A,wrap(async(req,res)=>{
 const r=await q("update users set is_active=false where id=$1 and role<>'admin' returning id",[req.params.id]);
 if(!r.length)return res.status(404).json({error:'User not found'});
 await q('delete from sessions where user_id=$1',[req.params.id]);
 await log(req,req.user,'user_delete #'+req.params.id);res.json({ok:true})}));

// --- clients: admin CRUD, researcher CRU, ops read
app.get('/api/clients',auth,wrap(async(req,res)=>res.json(await q('select c.*,u.name owner from clients c left join users u on u.id=c.created_by where not c.is_deleted order by c.updated_at desc'))));
app.post('/api/clients',auth,W,wrap(async(req,res)=>{
 const{company,contact,email,status,notes}=req.body;
 if(!company)return res.status(400).json({error:'Company name is required'});
 const[c]=await q("insert into clients(company,contact,email,status,notes,created_by) values($1,$2,$3,coalesce($4,'lead'),$5,$6) returning id",[company,contact,email,status,notes,req.user.id]);
 await log(req,req.user,'client_create #'+c.id);res.json(c)}));
app.put('/api/clients/:id',auth,W,wrap(async(req,res)=>{
 const{company,contact,email,status,notes}=req.body;
 await q('update clients set company=$1,contact=$2,email=$3,status=$4,notes=$5,updated_at=now() where id=$6 and not is_deleted',[company,contact,email,status,notes,req.params.id]);
 await log(req,req.user,'client_update #'+req.params.id);res.json({ok:true})}));
app.delete('/api/clients/:id',auth,A,wrap(async(req,res)=>{
 await q('update clients set is_deleted=true,updated_at=now() where id=$1',[req.params.id]);
 await log(req,req.user,'client_delete #'+req.params.id);res.json({ok:true})}));

// --- audit log: admin read-only (no write endpoints = append-only)
app.get('/api/audit',auth,A,wrap(async(req,res)=>{
 const s=req.query.q||'',p=Math.max(1,+req.query.page||1);
 res.json(await q("select * from audit_logs where coalesce(email,'') ilike $1 order by ts desc limit 25 offset $2",['%'+s+'%',(p-1)*25]))}));

app.get('/api/researchers/activity',auth,A,wrap(async(req,res)=>{
res.json(await q(`select u.id,u.name,u.email,u.is_active,u.created_at joined,
  count(c.id) filter (where not c.is_deleted)::int total,
  coalesce(json_agg(json_build_object('id',c.id,'company',c.company,'contact',c.contact,'email',c.email,'status',c.status,'notes',c.notes,'created_at',c.created_at) order by c.created_at desc) filter (where c.id is not null and not c.is_deleted),'[]'::json) clients
  from users u left join clients c on c.created_by=u.id
  where u.role='researcher' group by u.id order by total desc,u.name`))}));
 
db.query(fs.readFileSync('schema.sql','utf8')).then(()=>app.listen(process.env.PORT||3000,()=>console.log('Running on http://localhost:'+(process.env.PORT||3000)))).catch(x=>{console.error(x);process.exit(1)});
