@echo off
set VITE_API_BASE=http://127.0.0.1:8787
set VITE_API_TOKEN=dev-token-change-me
cd /d "%~dp0.."
npm run dev -w @pqc-dump/web
