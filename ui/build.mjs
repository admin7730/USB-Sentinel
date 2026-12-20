import {build} from 'esbuild'
import {copyFileSync,mkdirSync} from 'node:fs'
mkdirSync('dist',{recursive:true})
await build({entryPoints:['src/main.tsx'],outfile:'dist/app.js',bundle:true,jsx:'automatic',minify:true,legalComments:'inline',target:'chrome130',define:{'process.env.NODE_ENV':'"production"'}})
copyFileSync('src/index.html','dist/index.html')
