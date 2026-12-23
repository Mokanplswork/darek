const TIMES = ["08:00","09:00","10:00","11:00","12:00","13:00","14:00","15:00","16:00"];
const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS push_subscriptions (id TEXT PRIMARY KEY, endpoint TEXT UNIQUE NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
  "CREATE TABLE IF NOT EXISTS appointments (id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, phone TEXT NOT NULL, email TEXT, service TEXT NOT NULL, note TEXT, date TEXT NOT NULL, time TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', source TEXT NOT NULL DEFAULT 'web', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
  "CREATE TABLE IF NOT EXISTS blocked_dates (id TEXT PRIMARY KEY, start_date TEXT NOT NULL, end_date TEXT NOT NULL, note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
  "CREATE INDEX IF NOT EXISTS appointments_date_idx ON appointments(date)",
  "CREATE INDEX IF NOT EXISTS blocked_dates_range_idx ON blocked_dates(start_date,end_date)",
  "CREATE UNIQUE INDEX IF NOT EXISTS appointments_slot_unique ON appointments(date,time) WHERE status IN ('pending','confirmed')"
];

const VAPID_PUBLIC_KEY = "BH2ZLA4IVy_-pfPyCo6gEdofNE5fYd7OCXVzOeluWSfOp399ouJXK-Qdxfw3WNKduQLsBJkyjCg6iPmExWJ9yrA";
const enc = s => new TextEncoder().encode(s);
function bytesToB64Url(bytes){let s="";for(const b of bytes)s+=String.fromCharCode(b);return btoa(s).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");}
function fromB64Url(s){const x=s.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(x+"=".repeat((4-x.length%4)%4)),c=>c.charCodeAt(0));}
function joinBytes(...parts){const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let at=0;for(const p of parts){out.set(p,at);at+=p.length;}return out;}
async function hkdf(ikm,salt,info,length){const key=await crypto.subtle.importKey("raw",ikm,"HKDF",false,["deriveBits"]);return new Uint8Array(await crypto.subtle.deriveBits({name:"HKDF",hash:"SHA-256",salt,info},key,length*8));}
async function vapidToken(endpoint,env){
 const aud=new URL(endpoint).origin,now=Math.floor(Date.now()/1000);
 const header=bytesToB64Url(enc(JSON.stringify({typ:"JWT",alg:"ES256"})));
 const payload=bytesToB64Url(enc(JSON.stringify({aud,exp:now+12*60*60,sub:"https://darek.adamv5611.workers.dev/"})));
 const input=header+"."+payload;
 const key=await crypto.subtle.importKey("jwk",JSON.parse(env.VAPID_PRIVATE_KEY),{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);
 const sig=new Uint8Array(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key,enc(input)));
 return input+"."+bytesToB64Url(sig);
}
async function sendWebPush(subscription,payload,env){
 const uaPublic=fromB64Url(subscription.keys.p256dh),authSecret=fromB64Url(subscription.keys.auth);
 const serverPair=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
 const serverPublic=new Uint8Array(await crypto.subtle.exportKey("raw",serverPair.publicKey));
 const uaKey=await crypto.subtle.importKey("raw",uaPublic,{name:"ECDH",namedCurve:"P-256"},false,[]);
 const shared=new Uint8Array(await crypto.subtle.deriveBits({name:"ECDH",public:uaKey},serverPair.privateKey,256));
 const info=joinBytes(enc("WebPush: info\0"),uaPublic,serverPublic);
 const ikm=await hkdf(shared,authSecret,info,32);
 const salt=crypto.getRandomValues(new Uint8Array(16));
 const cek=await hkdf(ikm,salt,enc("Content-Encoding: aes128gcm\0"),16);
 const nonce=await hkdf(ikm,salt,enc("Content-Encoding: nonce\0"),12);
 const aesKey=await crypto.subtle.importKey("raw",cek,{name:"AES-GCM"},false,["encrypt"]);
 const plain=joinBytes(enc(JSON.stringify(payload)),new Uint8Array([2]));
 const cipher=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:nonce},aesKey,plain));
 const body=joinBytes(salt,new Uint8Array([0,0,16,0]),new Uint8Array([serverPublic.length]),serverPublic,cipher);
 const jwt=await vapidToken(subscription.endpoint,env);
 return fetch(subscription.endpoint,{method:"POST",headers:{"TTL":"60","Content-Type":"application/octet-stream","Content-Encoding":"aes128gcm","Authorization":"vapid t="+jwt+", k="+VAPID_PUBLIC_KEY},body});
}
async function sendPushToAll(db,env,payload){
 const rows=(await db.prepare("SELECT id,endpoint,p256dh,auth FROM push_subscriptions").all()).results;
 await Promise.all(rows.map(async row=>{
  try{const r=await sendWebPush({endpoint:row.endpoint,keys:{p256dh:row.p256dh,auth:row.auth}},payload,env);if(r.status===404||r.status===410)await db.prepare("DELETE FROM push_subscriptions WHERE id=?").bind(row.id).run();}
  catch(e){console.error("Push delivery failed",String(e));}
 }));
}

const json = (data, status=200) => new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const validDate = s => /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s+"T12:00:00Z"));
const id = () => crypto.randomUUID();
async function init(db){ for (const sql of SCHEMA) await db.prepare(sql).run(); }
function b64url(bytes){let binary="";for(const b of bytes)binary+=String.fromCharCode(b);return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");}
async function sessionSignature(expiry, password){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode("darek-admin:"+expiry))));
}
async function admin(request, env){
  if(!env.ADMIN_PASSWORD) return false;
  const cookie=(request.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("darek_admin="));
  if(cookie){
    const value=cookie.slice("darek_admin=".length),parts=value.split(".");
    if(parts.length===2 && /^\d+$/.test(parts[0]) && Number(parts[0])>Math.floor(Date.now()/1000)){
      const expected=await sessionSignature(parts[0],env.ADMIN_PASSWORD);
      if(parts[1]===expected)return true;
    }
  }
  const h=request.headers.get("authorization")||"";
  if(!h.startsWith("Basic ")) return false;
  try { const raw=atob(h.slice(6)); const i=raw.indexOf(":"); return i>=0 && raw.slice(i+1)===env.ADMIN_PASSWORD; } catch { return false; }
}
function blocked(date, rows){ return rows.some(x=>date>=x.start_date && date<=x.end_date); }
function appointmentDateLabel(date){
 const parts=new Intl.DateTimeFormat("en-CA",{timeZone:"Europe/Prague",year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(new Date());
 const part=k=>parts.find(x=>x.type===k).value;
 const today=Date.UTC(Number(part("year")),Number(part("month"))-1,Number(part("day")));
 const [year,month,day]=date.split("-").map(Number);
 const target=Date.UTC(year,month-1,day);
 const daysAway=Math.round((target-today)/86400000);
 if(daysAway===0)return "Сьогодні";
 if(daysAway===1)return "Завтра";
 const weekdayIndex=new Date(target).getUTCDay();
 const weekdays=["у неділю","у понеділок","у вівторок","у середу","у четвер","у п’ятницю","у суботу"];
 const weekday=weekdays[weekdayIndex];
 const todayWeekday=new Date(today).getUTCDay();
 const mondayOfThisWeek=today-((todayWeekday+6)%7)*86400000;
 if(target>=mondayOfThisWeek&&target<mondayOfThisWeek+7*86400000)return weekday;
 const fullDate=new Intl.DateTimeFormat("uk-UA",{timeZone:"UTC",day:"numeric",month:"long"}).format(new Date(target));
 return weekday+", "+fullDate;
}
export default {
 async fetch(request, env, ctx){
  const url=new URL(request.url);
  if(!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
  if(request.method==="OPTIONS") return new Response(null,{status:204,headers:{"access-control-allow-origin":url.origin,"access-control-allow-methods":"GET,POST,DELETE,OPTIONS","access-control-allow-headers":"content-type,authorization"}});
  if(!env.DB) return json({error:"Database binding DB is not configured."},503);
  try {
   await init(env.DB);
   if(url.pathname==="/api/health" && request.method==="GET") return json({ok:true});
   if(url.pathname==="/api/admin/login" && request.method==="POST"){
    if(request.headers.get("origin")!==url.origin)return json({error:"Invalid request origin."},403);
    if(!env.ADMIN_PASSWORD)return json({error:"Admin password is not configured."},503);
    const body=await request.json();if(!body||typeof body.password!=="string"||body.password!==env.ADMIN_PASSWORD)return json({error:"Incorrect password."},401);
    const expiry=String(Math.floor(Date.now()/1000)+60*60*24*30),signature=await sessionSignature(expiry,env.ADMIN_PASSWORD);
    return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store","set-cookie":`darek_admin=${expiry}.${signature}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000; Expires=${new Date(Number(expiry)*1000).toUTCString()}`}});
   }
   if(url.pathname==="/api/admin/logout" && request.method==="POST"){
    return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store","set-cookie":"darek_admin=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"}});
   }
   if(url.pathname==="/api/availability" && request.method==="GET"){
    const month=url.searchParams.get("month")||"";
    if(!/^\d{4}-\d{2}$/.test(month)) return json({error:"Invalid month."},400);
    const start=month+"-01", end=month+"-31";
    const [booked,blocks]=await Promise.all([
      env.DB.prepare("SELECT date,time FROM appointments WHERE date BETWEEN ? AND ? AND status IN ('pending','confirmed')").bind(start,end).all(),
      env.DB.prepare("SELECT start_date,end_date FROM blocked_dates WHERE end_date>=? AND start_date<=?").bind(start,end).all()
    ]);
    const unavailable=blocks.results.flatMap(b=>{const out=[];let d=new Date(b.start_date+"T12:00:00Z"),last=new Date(b.end_date+"T12:00:00Z");while(d<=last&&out.length<370){out.push(d.toISOString().slice(0,10));d.setUTCDate(d.getUTCDate()+1)}return out});
    return json({times:TIMES,booked:booked.results,blocked:[...new Set(unavailable)]});
   }
   if(url.pathname==="/api/appointments" && request.method==="POST"){
    const body=await request.json();
    const {name,phone,email="",service,note="",date,time}=body||{};
    if(typeof name!=="string"||name.trim().length<2||name.length>120||typeof phone!=="string"||phone.trim().length<5||phone.length>40||typeof service!=="string"||service.length>40||!validDate(date)||!TIMES.includes(time)) return json({error:"Please check the required booking details."},400);
    const d=new Date(date+"T12:00:00Z"); if(d.getUTCDay()===0||d.getUTCDay()===6||date<new Date().toISOString().slice(0,10)) return json({error:"This date is not available."},409);
    const blocks=(await env.DB.prepare("SELECT start_date,end_date FROM blocked_dates WHERE end_date>=? AND start_date<=?").bind(date,date).all()).results;
    if(blocked(date,blocks)) return json({error:"This date is blocked. Please choose another date."},409);
    const appointmentId=id();
    try {
      await env.DB.prepare("INSERT INTO appointments(id,customer_name,phone,email,service,note,date,time,status,source) VALUES(?,?,?,?,?,?,?,?, 'pending','web')").bind(appointmentId,name.trim(),phone.trim(),String(email).slice(0,160),service,String(note).slice(0,1000),date,time).run();
    } catch(e){ if(String(e).toLowerCase().includes("unique")) return json({error:"That time has just been booked. Please choose another time."},409); throw e; }
    if(ctx&&typeof ctx.waitUntil==="function")ctx.waitUntil(sendPushToAll(env.DB,env,{title:"Нова заявка на запис",body:name.trim()+" · "+appointmentDateLabel(date)+" о "+time,url:"/admin.html"}));
    return json({ok:true,id:appointmentId,message:"Your appointment request has been received. The office will contact you to confirm it."},201);
   }
   if(url.pathname==="/api/push/public-key" && request.method==="GET") return json({publicKey:VAPID_PUBLIC_KEY});
   if(url.pathname.startsWith("/api/admin/")){
    if(!await admin(request,env)) return json({error:env.ADMIN_PASSWORD?"Authentication required.":"Admin password is not configured in Cloudflare yet."},401);

    if(url.pathname==="/api/admin/push/subscribe" && request.method==="POST"){
      const b=await request.json();const s=b&&b.subscription;
      if(!s||typeof s.endpoint!=="string"||!s.keys||typeof s.keys.p256dh!=="string"||typeof s.keys.auth!=="string")return json({error:"Invalid push subscription."},400);
      await env.DB.prepare("INSERT INTO push_subscriptions(id,endpoint,p256dh,auth) VALUES(?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET p256dh=excluded.p256dh,auth=excluded.auth").bind(id(),s.endpoint,s.keys.p256dh,s.keys.auth).run();
      return json({ok:true});
    }
    if(url.pathname==="/api/admin/push/subscribe" && request.method==="DELETE"){
      const b=await request.json();if(b&&typeof b.endpoint==="string")await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint=?").bind(b.endpoint).run();return json({ok:true});
    }
    if(url.pathname==="/api/admin/push/test" && request.method==="POST"){
      const count=(await env.DB.prepare("SELECT COUNT(*) AS n FROM push_subscriptions").first()).n;
      if(!count)return json({error:"No phone is subscribed yet."},404);
      await sendPushToAll(env.DB,env,{title:"Сповіщення KANCELAR.",body:"Сповіщення на цьому телефоні працюють.",url:"/admin.html"});
      return json({ok:true});
    }
    if(url.pathname==="/api/admin/appointments" && request.method==="GET"){
      const rows=await env.DB.prepare("SELECT * FROM appointments WHERE status IN ('pending','confirmed') ORDER BY date,time").all(); return json({appointments:rows.results});
    }
    if(url.pathname==="/api/admin/appointments" && request.method==="POST"){
      const b=await request.json(); const {name,date,phone="",email="",service="other",note="",time}=b||{};
      if(typeof name!=="string"||name.trim().length<2||name.trim().length>120||!validDate(date)) return json({error:"Please enter a name and a valid date."},400);
      const d=new Date(date+"T12:00:00Z");if(d.getUTCDay()===0||d.getUTCDay()===6||date<new Date().toISOString().slice(0,10))return json({error:"This date is not available for appointments."},409);
      const blocks=(await env.DB.prepare("SELECT start_date,end_date FROM blocked_dates WHERE end_date>=? AND start_date<=?").bind(date,date).all()).results;
      if(blocked(date,blocks)) return json({error:"This date is blocked."},409);
      const occupied=(await env.DB.prepare("SELECT time FROM appointments WHERE date=? AND status IN ('pending','confirmed')").bind(date).all()).results.map(x=>x.time);
      const chosenTime=time&&TIMES.includes(time)?time:TIMES.find(t=>!occupied.includes(t));if(!chosenTime)return json({error:"This date is fully booked. Choose another date."},409);
      const appointmentId=id();
      try{await env.DB.prepare("INSERT INTO appointments(id,customer_name,phone,email,service,note,date,time,status,source) VALUES(?,?,?,?,?,?,?,?, 'confirmed','phone')").bind(appointmentId,name.trim(),String(phone).slice(0,40),String(email).slice(0,160),service,String(note).slice(0,1000),date,chosenTime).run()}catch(e){if(String(e).toLowerCase().includes("unique"))return json({error:"That time was just taken. Please try again."},409);throw e}
      return json({ok:true,id:appointmentId,time:chosenTime},201);
    }
    if(url.pathname==="/api/admin/blocks" && request.method==="GET"){
      const rows=await env.DB.prepare("SELECT * FROM blocked_dates ORDER BY start_date").all();return json({blocks:rows.results});
    }
    if(url.pathname==="/api/admin/blocks" && request.method==="POST"){
      const b=await request.json();const {startDate,endDate,note=""}=b||{};
      if(!validDate(startDate)||!validDate(endDate)||endDate<startDate)return json({error:"Choose a valid date range."},400);
      const booked=await env.DB.prepare("SELECT date FROM appointments WHERE date BETWEEN ? AND ? AND status IN ('pending','confirmed') LIMIT 1").bind(startDate,endDate).first();if(booked)return json({error:"This range includes a date with an appointment. Booked dates cannot be blocked."},409);
      const blockId=id();await env.DB.prepare("INSERT INTO blocked_dates(id,start_date,end_date,note) VALUES(?,?,?,?)").bind(blockId,startDate,endDate,String(note).slice(0,200)).run();return json({ok:true,id:blockId},201);
    }
    if(url.pathname.startsWith("/api/admin/appointments/") && request.method==="DELETE"){
      const appointmentId=url.pathname.split("/").pop();await env.DB.prepare("UPDATE appointments SET status='cancelled' WHERE id=?").bind(appointmentId).run();return json({ok:true});
    }
    if(url.pathname.startsWith("/api/admin/blocks/") && request.method==="DELETE"){
      const blockId=url.pathname.split("/").pop();await env.DB.prepare("DELETE FROM blocked_dates WHERE id=?").bind(blockId).run();return json({ok:true});
    }
   }
   return json({error:"Not found."},404);
  }catch(e){return json({error:"Server error.",detail:env.ENVIRONMENT==="development"?String(e):undefined},500)}
 }
};