# X3DH

this project is proof of concept for x3gh(Extended Triple Diffie-Hellman) encryption mechanizm,which specifically resolves the problem of encryption when one party is offline.      

* description
imagine person A want to send an encrypted message to person B but person B is currently offline, thus person A shall wait till person B is online to come to agreement on the encryption keys they use to encrypt the message.which is annoying right?  but x3dh solves this by enabling person A get the necessary bundle of keys he need to encrypt the message from server in secure way even though person B is offline ><

---

#### USAGE

Terminal-1 :` cargo run -p server `
Terminal-2 :` cargo run -p cli bob alice `
Terminal-3 :` cargo run -p cli alice bob `

---
#### resource
for more datailed description i recommend you watch this video.
[youtube](https://youtu.be/BL3YRiPXlJY?si=98_danKA2ZR-W9wq)