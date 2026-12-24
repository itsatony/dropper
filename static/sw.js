// sw.js - receives what the phone's share menu sends to the installed app. The share is kept
// in this browser only, and the upload or clipboard page then sends it with the normal login
// and origin checks. Nothing else is intercepted and no page is cached.
"use strict";

var CACHE = "dropper-share";

self.addEventListener("install", function () { self.skipWaiting(); });
self.addEventListener("activate", function (e) { e.waitUntil(self.clients.claim()); });

self.addEventListener("fetch", function (e) {
  if (e.request.method !== "POST" || new URL(e.request.url).pathname !== "/share-target") return;
  // Any website could post a form here. The phone's share menu sends no referrer; a page does,
  // unless it hides it, so the pages also ask before they use what arrived.
  if (e.request.referrer && new URL(e.request.referrer).origin !== self.location.origin) {
    e.respondWith(Response.redirect("/", 303));
    return;
  }
  e.respondWith((async function () {
    var form = await e.request.formData();
    var files = form.getAll("files").filter(function (f) { return f instanceof File; });
    await caches.delete(CACHE);
    var cache = await caches.open(CACHE);
    if (files.length) {
      await Promise.all(files.map(function (f, i) {
        return cache.put("/shared/file/" + i, new Response(f, { headers: { "X-Name": encodeURIComponent(f.name), "Content-Type": f.type || "application/octet-stream" } }));
      }));
      return Response.redirect("/", 303);
    }
    var parts = ["title", "text", "url"].map(function (k) { return form.get(k); }).filter(Boolean);
    // a shared link often arrives as text AND url: keep each part once
    await cache.put("/shared/text", new Response(parts.filter(function (p, i) { return parts.indexOf(p) === i; }).join("\n")));
    return Response.redirect("/clipboard", 303);
  })());
});
