// Only this Edge Function can create confirmed MORAKEM accounts. Never log request bodies.
const base = Deno.env.get("SUPABASE_URL")!;
const keys = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") || "{}");
const secret = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}").default;
const headers = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Cache-Control": "no-store",
  "Content-Type": "application/json",
  "X-Content-Type-Options": "nosniff"
};
const reply = (status: number, code: string) => new Response(JSON.stringify({code}),{status,headers});
const hex = async (value: string) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))), b => b.toString(16).padStart(2,"0")).join("");
async function post(path:string, data:unknown) {
 const auth: Record<string,string> = {apikey:secret,"Content-Type":"application/json"};
 if(!secret.startsWith("sb_secret_")) auth.Authorization="Bearer "+secret;
 return await fetch(base+path,{method:"POST",headers:auth,body:JSON.stringify(data),signal:AbortSignal.timeout(9000)});
}
Deno.serve(async req=>{
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 if(req.method!=="POST")return reply(405,"method");
 if(!secret||!base)return reply(503,"setup");
 const pub=req.headers.get("apikey");
 if(!pub||!pub.startsWith("sb_publishable_"))return reply(401,"key");
 try{
  // Validate the browser key against this project even on older Edge runtimes.
  if(Object.keys(keys).length){
   if(!Object.values(keys).includes(pub))return reply(401,"key");
  }else{
   const check=await fetch(base+"/auth/v1/settings",{headers:{apikey:pub},signal:AbortSignal.timeout(4000)});
   await check.body?.cancel();if(!check.ok)return reply(401,"key");
  }
  if(!req.headers.get("content-type")?.startsWith("application/json")||Number(req.headers.get("content-length"))>1024)return reply(400,"format");
  const text=await req.text();
  if(text.length>512)return reply(400,"format");
  const input=JSON.parse(text);
  const name=typeof input?.username==="string"?input.username.trim().normalize("NFKC").toLowerCase():"";
  const password=input?.password;
  if(!/^[a-z0-9_ء-غف-ي٠-٩]{3,20}$/u.test(name)||typeof password!=="string"||password.length<10||new TextEncoder().encode(password).length>72||!password.trim())return reply(400,"format");
  const network=req.headers.get("cf-connecting-ip")||req.headers.get("x-real-ip")||req.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim()||"unknown";
  const bucket_id=await hex("morakem-signup:"+network);
  const gate=await post("/rest/v1/rpc/morakem_signup_gate",{bucket_id});
  if(!gate.ok)return reply(503,"setup");
  if(await gate.json()!==true)return reply(429,"later");
  const email="mk4-"+(await hex("morakem-v4:"+name)).slice(0,48)+"@users.morakem.invalid";
  const saved=await post("/auth/v1/admin/users",{email,password,email_confirm:true,app_metadata:{morakem:"v4",morakem_name:name}});
  if(!saved.ok){
   const err=await saved.json().catch(()=>({}));
   if(err?.code==="email_exists"||err?.error_code==="email_exists"||saved.status===409)return reply(409,"taken");
   if(saved.status===429)return reply(429,"later");
   if(saved.status===422)return reply(422,"rejected");
   return reply(503,"unavailable");
  }
  await saved.body?.cancel();
  return reply(201,"created");
 }catch(e){return reply(e instanceof SyntaxError?400:503,e instanceof SyntaxError?"format":"unavailable")}
});
