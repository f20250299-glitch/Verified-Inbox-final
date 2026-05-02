fetch('http://127.0.0.1:3000/api/config').then(async res => { console.log(res.status); console.log(await res.text()); }).catch(console.error);
