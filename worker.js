const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization"
};
const json = (data, status=200) => new Response(JSON.stringify(data), {status,headers:{"Content-Type":"application/json; charset=utf-8",...cors}});
const MAX = 5 * 1024 * 1024;
const TYPES = new Set(["image/jpeg","image/png","image/webp"]);
function b64url(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")}
async function signToken(secret,payload){
 const enc=new TextEncoder(),header=b64url(enc.encode(JSON.stringify({alg:"HS256",typ:"JWT"}))),body=b64url(enc.encode(JSON.stringify(payload)));
 const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 const sig=await crypto.subtle.sign("HMAC",key,enc.encode(header+"."+body));return header+"."+body+"."+b64url(sig)
}
async function verifyToken(secret,token){
 try{const [h,p,s]=token.split(".");const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["verify"]);const sig=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));const ok=await crypto.subtle.verify("HMAC",key,sig,new TextEncoder().encode(h+"."+p));const data=JSON.parse(atob(p.replace(/-/g,"+").replace(/_/g,"/")));return ok&&data.exp>Date.now()/1000}catch{return false}
}
function safeText(v,n){return String(v||"").trim().slice(0,n)}
async function saveImage(bucket,file,prefix){
 if(!file||!TYPES.has(file.type)||file.size>MAX)throw Error("ছবির ধরন বা ফাইলের সাইজ গ্রহণযোগ্য নয় (সর্বোচ্চ ৫ MB)");
 const ext=file.type==="image/jpeg"?"jpg":file.type==="image/png"?"png":"webp";
 const key=prefix+"/"+crypto.randomUUID()+"."+ext;
 await bucket.put(key,await file.arrayBuffer(),{httpMetadata:{contentType:file.type,cacheControl:"private, max-age=0"}});
 return key
}
async function requireAdmin(req,env){
 const token=(req.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"") || new URL(req.url).searchParams.get("token") || "";
 if(!token||!await verifyToken(env.JWT_SECRET,token))throw new Error("অনুমতি নেই। আবার লগইন করুন।")
}
export default {
 async fetch(req,env){
  if(req.method==="OPTIONS")return new Response(null,{headers:cors});
  const url=new URL(req.url),path=url.pathname;
  try{
   if(path==="/api/health")return json({ok:true,service:"Banglar Bandhan API"});
   if(path==="/api/register"&&req.method==="POST"){
    const f=await req.formData(),name=safeText(f.get("name"),100),dob=safeText(f.get("dob"),10),gender=safeText(f.get("gender"),20),phone=safeText(f.get("phone"),20);
    if(!name||!dob||!gender||!phone||!f.get("consent"))return json({error:"সব বাধ্যতামূলক তথ্য পূরণ করুন এবং সম্মতি দিন।"},400);
    const birth=new Date(dob);if(Number.isNaN(birth.getTime())||birth>new Date())return json({error:"সঠিক জন্মতারিখ দিন।"},400);
    if(!/^[0-9+ -]{10,16}$/.test(phone))return json({error:"সঠিক মোবাইল নম্বর দিন।"},400);
    const profile=f.get("profile_photo"),gallery=f.getAll("gallery_photos").filter(x=>x&&x.size>0);
    if(!(profile instanceof File)||gallery.length>5)return json({error:"প্রোফাইল ছবি দিন এবং অতিরিক্ত সর্বোচ্চ ৫টি ছবি দিন।"},400);
    const id=crypto.randomUUID(),keys=[];
    try{
     const photo=await saveImage(env.BUCKET,profile,"profiles/"+id);keys.push(photo);
     const galleryKeys=[];for(const file of gallery){galleryKeys.push(await saveImage(env.BUCKET,file,"gallery/"+id));keys.push(galleryKeys[galleryKeys.length-1])}
     await env.DB.prepare("INSERT INTO members (id,name,dob,gender,phone,education,occupation,bio,photo_key,gallery_keys,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(id,name,dob,gender,phone,safeText(f.get("education"),150),safeText(f.get("occupation"),150),safeText(f.get("bio"),1500),photo,JSON.stringify(galleryKeys),"pending",new Date().toISOString()).run();
     return json({ok:true,id},201)
    }catch(e){for(const key of keys)await env.BUCKET.delete(key).catch(()=>{});throw e}
   }
   if(path==="/api/admin/login"&&req.method==="POST"){
    const data=await req.json();if(!env.ADMIN_PASSWORD||!env.JWT_SECRET)return json({error:"অ্যাডমিন secrets কনফিগার করা নেই।"},500);
    if(data.password!==env.ADMIN_PASSWORD)return json({error:"পাসওয়ার্ড সঠিক নয়।"},401);
    const token=await signToken(env.JWT_SECRET,{role:"admin",exp:Math.floor(Date.now()/1000)+8*60*60});return json({token})
   }
   if(path.startsWith("/api/admin/")){
    await requireAdmin(req,env);
    if(path==="/api/admin/members"&&req.method==="GET"){
     const {results}=await env.DB.prepare("SELECT id,name,dob,gender,phone,status,photo_key,created_at FROM members ORDER BY created_at DESC").all();
     const members=await Promise.all(results.map(async m=>({...m,photo_url:"/api/admin/photo/"+encodeURIComponent(m.id)})));
     return json({members})
    }
    const photoMatch=path.match(/^\/api\/admin\/photo\/([a-f0-9-]+)$/i);
    if(photoMatch&&req.method==="GET"){
     const m=await env.DB.prepare("SELECT photo_key FROM members WHERE id=?").bind(photoMatch[1]).first();if(!m)return json({error:"Not found"},404);
     const obj=await env.BUCKET.get(m.photo_key);if(!obj)return json({error:"ছবি পাওয়া যায়নি"},404);
     return new Response(obj.body,{headers:{"Content-Type":obj.httpMetadata?.contentType||"application/octet-stream","Cache-Control":"no-store",...cors}})
    }
    const memberMatch=path.match(/^\/api\/admin\/members\/([a-f0-9-]+)$/i);
    if(memberMatch&&req.method==="PATCH"){
     const data=await req.json();if(!["approved","pending","rejected"].includes(data.status))return json({error:"অবস্থা সঠিক নয়"},400);
     await env.DB.prepare("UPDATE members SET status=? WHERE id=?").bind(data.status,memberMatch[1]).run();return json({ok:true})
    }
    if(memberMatch&&req.method==="DELETE"){
     const m=await env.DB.prepare("SELECT photo_key,gallery_keys FROM members WHERE id=?").bind(memberMatch[1]).first();if(!m)return json({error:"সদস্য পাওয়া যায়নি"},404);
     await env.DB.prepare("DELETE FROM members WHERE id=?").bind(memberMatch[1]).run();
     const keys=[m.photo_key,...JSON.parse(m.gallery_keys||"[]")];for(const k of keys)if(k)await env.BUCKET.delete(k);
     return json({ok:true})
    }
   }
   return json({error:"এই API route পাওয়া যায়নি"},404)
  }catch(e){return json({error:e.message||"সার্ভার ত্রুটি"},500)}
 }
};