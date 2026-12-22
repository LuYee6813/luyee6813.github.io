'use strict'
const space='yukitabi-v1-'
const version='20261222-b'
const cacheName=space+version
const resources=['./',...Array.from({length:14},(_,i)=>'journal-'+version+'-'+i+'.bin')]
const matchList=new Set(resources.map(p=>new URL(p,self.registration.scope).href))
self.addEventListener('install',evt=>evt.waitUntil((async()=>{
 const cache=await caches.open(cacheName)
 await cache.addAll(resources.map(path=>new Request(new URL(path,self.registration.scope),{cache:'reload'})))
 await self.skipWaiting()
})()))
self.addEventListener('activate',evt=>evt.waitUntil((async()=>{
 for(const name of await caches.keys())if(name.startsWith(space)&&name!==cacheName)await caches.delete(name)
 await self.clients.claim()
})()))
self.addEventListener('fetch',evt=>{
 const req=evt.request
 if(req.method!=='GET'||!matchList.has(req.url))return
 evt.respondWith((async()=>{
  const c=await caches.open(cacheName)
  if(req.mode==='navigate'){
   try{const fresh=await fetch(req,{cache:'no-cache'});if(fresh.ok)return fresh}catch{}
  }
  return (await c.match(req))||fetch(req)
 })())
})
