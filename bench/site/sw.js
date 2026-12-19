self.__precacheManifest=[{"url":"/static/js/vendor.c81d.js","revision":"c81d"},{"url":"/index.html","revision":"1"}];
self.addEventListener('install',e=>e.waitUntil(caches.open('v1').then(c=>c.addAll(self.__precacheManifest.map(x=>x.url)))));
