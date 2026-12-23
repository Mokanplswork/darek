const TIMES = ["08:00","09:00","10:00","11:00","12:00","13:00","14:00","15:00","16:00"];
const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS appointments (id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, phone TEXT NOT NULL, email TEXT, service TEXT NOT NULL, note TEXT, date TEXT NOT NULL, time TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', source TEXT NOT NULL DEFAULT 'web', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
  "CREATE TABLE IF NOT EXISTS blocked_dates (id TEXT PRIMARY KEY, start_date TEXT NOT NULL, end_date TEXT NOT NULL, note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
  "CREATE INDEX IF NOT EXISTS appointments_date_idx ON appointments(date)",
  "CREATE INDEX IF NOT EXISTS blocked_dates_range_idx ON blocked_dates(start_date,end_date)",
  "CREATE UNIQUE INDEX IF NOT EXISTS appointments_slot_unique ON appointments(date,time) WHERE status IN ('pending','confirmed')"
];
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
export default {
 async fetch(request, env){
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
    return json({ok:true,id:appointmentId,message:"Your appointment request has been received. The office will contact you to confirm it."},201);
   }
   if(url.pathname.startsWith("/api/admin/")){
    if(!await admin(request,env)) return json({error:env.ADMIN_PASSWORD?"Authentication required.":"Admin password is not configured in Cloudflare yet."},401);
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