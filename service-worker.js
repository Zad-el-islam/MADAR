const scope=self.registration.scope;
const prefix="morakem-v4-"+scope+"-",cacheName=prefix+"c0b23a6e4c7fccf9";
const files=["index.html","manifest.webmanifest","icon-192.webp","icon-512.webp"].map(name=>new URL(name,scope).href);
self.addEventListener("install",e=>e.waitUntil((async()=>{
 const cache=await caches.open(cacheName);
 await cache.addAll(files.map(url=>new Request(url,{cache:"reload"})));
 await self.skipWaiting();
})()));
self.addEventListener("message",e=>{if(e.data==="activate")e.waitUntil(self.skipWaiting())});
self.addEventListener("activate",e=>e.waitUntil((async()=>{
 for(const name of await caches.keys()){
  if((name.startsWith(prefix)||name.startsWith("madar-v3-"+scope+"-"))&&name!==cacheName)await caches.delete(name);
 }
 await self.clients.claim();
})()));
self.addEventListener("fetch",e=>{
 const req=e.request;if(req.method!=="GET")return;
 const url=new URL(req.url);url.hash="";url.search="";
 const path=url.href===scope?files[0]:url.href;
 if(!files.includes(path))return;
 e.respondWith((async()=>{const cache=await caches.open(cacheName);return await cache.match(path)||fetch(req)})());
});
self.addEventListener("notificationclick",event=>{
 event.notification.close();
 event.waitUntil((async()=>{
  for(const w of await self.clients.matchAll({type:"window",includeUncontrolled:true})){
   if(w.url.startsWith(scope)){await w.focus();w.postMessage("prayer");return}
  }
  return self.clients.openWindow(scope+"#prayer");
 })());
});
