import {compare,readFiles,demo} from './engine.js';
self.onmessage=async({data})=>{
 try{const pair=data.demo?demo():{source:await readFiles(data.source),target:await readFiles(data.target)};self.postMessage({report:await compare(pair.source,pair.target)});}
 catch(e){self.postMessage({error:e.message||'Audit failed'});}
};
