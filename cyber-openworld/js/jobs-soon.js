'use strict';
/* Tracks that are not built yet: one pin per district and the planned contract list shown on the phone.
   Each later build replaces a track's pin with its real contracts. */
SOON.push(
 {id:'soon-sysadmin',name:'Community Center',track:'sysadmin',tx:58.5,ty:41.5,later:'v0.9'},
 {id:'soon-cloud',name:'Northwind Labs',track:'cloud',tx:157.5,ty:20.5,later:'v1.0'},
 {id:'soon-ai',name:'Tech Park AI lab',track:'ai',tx:167.5,ty:20.5,later:'v1.0'});
const PLAN={
 foundations:{later:'v0.5'},
 soc:{later:'v0.6'},
 pentest:{later:'v0.8'},
 sysadmin:{later:'v0.9',hard:['Lock down SSH on a Linux box','Fix file permissions on a shared drive','Set up logging and log forwarding','Least-privilege accounts for a small firm','Harden a web server to a benchmark'],
  patch:['Patch a server without downtime','Restore from backup after a bad update','Expired certificate takes down a site','Disk full at a law office','Migrate a file server to Azure']},
 cloud:{later:'v1.0',mis:['Public storage bucket','Over-permissive IAM role','Open security group','Secrets in a code repo','Multi-cloud review (Azure, AWS, GCP)'],
  inc:['Leaked access key','Crypto-mining bill spike','Suspicious sign-ins in Entra ID','Deleted logs','Account takeover across two clouds']},
 ai:{later:'v1.0',red:['Prompt injection on a support chatbot','Data leak through a RAG app','Jailbreak of a policy filter','Poisoned document in a knowledge base','Agent with too many tool permissions'],
  rev:['Model card and data review','Access controls on an AI app','Logging and monitoring for an LLM','Third-party AI vendor risk','AI incident tabletop exercise']}};
