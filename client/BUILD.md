# Browser client (site/assets/near.js)

`near-entry.js` is bundled with `@nearai/inference-sdk@0.4.0` (MIT) into the site's
`assets/near.js`:

```bash
npm i @nearai/inference-sdk@0.4.0 esbuild
npx esbuild near-entry.js --bundle --format=iife --platform=browser --minify \
  --legal-comments=eof --target=es2022 --outfile=assets/near.js
```
