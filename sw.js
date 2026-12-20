const CACHE_NAME = 'kryfs-grade-calc-v107';
const ASSETS = [
  './',
  './index.html',
  './manifest.json',
  './logo.png',
  './icon-192.png',
  './icon-512.png',
  './kryfs_logo.png',
  'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js',
  'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js',
  'https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js',
  'https://cdn.jsdelivr.net/npm/tesseract.js@4.1.1/dist/tesseract.min.js',
  'https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap'
];

self.addEventListener('install', function (e) {
  e.waitUntil(
    caches.open(CACHE_NAME).then(function (cache) {
      return cache.addAll(ASSETS);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(
        keys.map(function (key) {
          if (key !== CACHE_NAME) {
            return caches.delete(key);
          }
        })
      );
    }).then(function () {
      return self.clients.claim();
    })
  );
});

self.addEventListener('fetch', function (e) {
  // Never cache API calls (always hit live server for auth, users, and calculations)
  if (e.request.url.indexOf('/api/') !== -1 || e.request.method !== 'GET') {
    e.respondWith(fetch(e.request));
    return;
  }

  // Network-First strategy for index.html & HTML pages so updates apply instantly on reload!
  if (e.request.mode === 'navigate' || e.request.url.includes('index.html') || e.request.url === self.location.origin + '/') {
    e.respondWith(
      fetch(e.request).then(function (networkResponse) {
        if (networkResponse && networkResponse.status === 200) {
          // clone now: the original is handed to the page and its body gets read
          var copy = networkResponse.clone();
          caches.open(CACHE_NAME).then(function (cache) {
            cache.put(e.request, copy);
          });
        }
        return networkResponse;
      }).catch(function () {
        return caches.match(e.request);
      })
    );
    return;
  }

  e.respondWith(
    caches.match(e.request).then(function (cachedResponse) {
      if (cachedResponse) {
        return cachedResponse;
      }
      return fetch(e.request).then(function (networkResponse) {
        if (networkResponse && networkResponse.status === 200) {
          var cacheable = e.request.url.startsWith('http') || e.request.url.startsWith(self.location.origin);
          if (cacheable) {
            return caches.open(CACHE_NAME).then(function (cache) {
              cache.put(e.request, networkResponse.clone());
              return networkResponse;
            });
          }
        }
        return networkResponse;
      });
    })
  );
});
