# Tidok 梯多克

A lightweight short-video platform that runs entirely on Cloudflare's free tier.
一个跑在 Cloudflare 免费额度上的轻量短视频平台。

Live demo: https://ruiyao.loc.cc

## Features
- Register / login (Chinese usernames supported)
- Upload videos up to 60MB, chunked storage in Workers KV
- Vertical immersive feed, like, comment, follow, search
- Single-file Worker (`worker.js`), D1 for data, KV for video chunks
- No build step, no framework, vanilla JS frontend

## Architecture
- Cloudflare Workers: API + frontend in one file
- D1 (SQLite): users, videos, likes, comments, follows, sessions
- Workers KV: video chunks (20MB per chunk)

## Deploy
1. Create a D1 database and a KV namespace in your Cloudflare account.
2. Create tables: users, videos, likes, comments, follows, sessions.
3. Deploy `worker.js` as a Worker with bindings `DB` (D1) and `TIDOK_KV` (KV).
4. Point your domain route to the Worker.

## License
MIT
