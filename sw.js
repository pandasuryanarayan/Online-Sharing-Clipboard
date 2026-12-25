/* SecureShare Pro — service worker.
 *
 * Why it exists: a phone browser holds static files in its HTTP cache and there
 * is no hard refresh on a phone, so a deploy could sit unseen for hours.
 *
 * What it does: every same-origin GET — the page, the stylesheet, the script,
 * the fonts — goes to the network with cache: 'no-store', which both skips the
 * HTTP cache and stops the response being stored in it. Nothing is kept here,
 * so there is no stale copy to serve and no cache to invalidate on deploy.
 *
 * Cross-origin requests (the Supabase API, the CDN scripts) are left alone.
 */
'use strict';

self.addEventListener('install', function () {
  // Take over as soon as the new worker is ready, without waiting for tabs to close.
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  // Control pages that were already open, so this load is covered too.
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', function (event) {
  const request = event.request;
  if (request.method !== 'GET') return;

  let url;
  try {
    url = new URL(request.url);
  } catch (e) {
    return;
  }
  if (url.origin !== self.location.origin) return;

  event.respondWith(fetch(request, { cache: 'no-store' }));
});
