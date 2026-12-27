<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="theme-color" content="#100f20">
<title>VINOD AVJS ENTERTAINMENT</title>
<!-- AdSense Auto Ads: ads appear only after Google approval and policy-compliant traffic -->
<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-8613836757545149" crossorigin="anonymous"></script>
<style>
*{box-sizing:border-box}
body{margin:0;background:#100f20;color:#fff;font-family:Arial,sans-serif;padding-bottom:88px}
header{background:#1b1933;padding:18px 12px;text-align:center;border-bottom:1px solid #383451;position:sticky;top:0;z-index:5}
header h2{margin:0;color:#f3c34c;font-size:21px}header p{margin:7px 0 0;color:#bbb}
main{max-width:760px;margin:auto;padding:14px}
.card{background:#1d1b38;border:1px solid #393653;border-radius:17px;padding:18px;margin:14px 0}
h3{color:#f3c34c;margin:0 0 14px}
input,textarea,select{width:100%;padding:13px;margin:7px 0;background:#292741;color:#fff;border:1px solid #484461;border-radius:10px;font-size:16px}
textarea{min-height:85px;resize:vertical}
button{background:#efbd42;color:#171321;border:0;padding:12px 16px;border-radius:10px;font-weight:bold;font-size:14px;cursor:pointer;margin:4px 2px}
button:disabled{opacity:.5}.danger{background:#ad354c;color:#fff}.secondary{background:#37334f;color:#fff}
nav{position:fixed;bottom:0;left:0;right:0;background:#1b1933;display:flex;justify-content:space-around;gap:3px;padding:9px 2px;z-index:10;border-top:1px solid #383451}
nav button{padding:11px 8px;font-size:12px;margin:0;flex:1}
.page{display:none}.page.active{display:block}.notice{text-align:center;color:#f3c34c;padding:8px;overflow-wrap:anywhere;min-height:20px}
.muted{color:#aaa;font-size:13px}.big{font-size:30px;color:#f3c34c;font-weight:bold;overflow-wrap:anywhere}
.hidden{display:none!important}a{color:#f3c34c}.post{border-bottom:1px solid #444;padding:14px 0}.post:last-child{border:0}
.post img,.story-img{width:100%;max-height:380px;object-fit:cover;border-radius:10px;margin-top:8px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.row>*{flex:1}
.pill{display:inline-block;border:1px solid #514b70;border-radius:30px;padding:7px 11px;color:#ddd;font-size:12px;margin:3px}
.ad-space{margin:14px 0;padding:12px;min-height:50px;text-align:center;color:#888;border:1px dashed #484461;border-radius:10px;font-size:12px}
.user-line{display:flex;align-items:center;gap:10px}.avatar{width:42px;height:42px;border-radius:50%;object-fit:cover;background:#37334f}
.actions{display:flex;gap:5px;flex-wrap:wrap}.actions button{font-size:12px;padding:9px 11px}
@media(max-width:390px){header h2{font-size:18px}nav button{font-size:10px;padding:10px 4px}.card{padding:15px}}
</style>
</head>
<body>
<header><h2>👑 VINOD AVJS ENTERTAINMENT</h2><p>Connect • Create • Earn</p></header>
<div id="notice" class="notice" aria-live="polite"></div>
<main>
<section id="authPage" class="page active">
 <div class="card">
  <h3>Welcome to VINOD AVJS ENTERTAINMENT</h3>
  <div id="loginBox">
   <h3>Login</h3>
   <input id="loginEmail" type="email" placeholder="Email" autocomplete="email">
   <input id="loginPassword" type="password" placeholder="Password" autocomplete="current-password">
   <button onclick="login()">Login</button>
   <p>New user? <a href="#" onclick="showRegister();return false">Create Account</a></p>
  </div>
  <div id="registerBox" class="hidden">
   <h3>Create Account</h3>
   <input id="regName" placeholder="Full Name" maxlength="100" autocomplete="name">
   <input id="regUsername" placeholder="Username (optional)" maxlength="30">
   <input id="regEmail" type="email" placeholder="Email" autocomplete="email">
   <input id="regPassword" type="password" placeholder="Password (minimum 8 characters)" autocomplete="new-password">
   <input id="regReferral" placeholder="Referral Code (optional)">
   <button onclick="register()">Register</button>
   <p>Already registered? <a href="#" onclick="showLogin();return false">Login</a></p>
  </div>
 </div>
</section>

<section id="homePage" class="page">
 <div class="card"><h3 id="welcome">Welcome 👋</h3><p>Welcome to your entertainment community.</p><button onclick="refreshHome()">Refresh Feed</button></div>
 <div class="card"><h3>Stories</h3><input id="storyUrl" type="url" placeholder="Story image/video URL (HTTPS)"><input id="storyCaption" placeholder="Story caption"><button onclick="createStory()">Add 24-hour Story</button><div id="stories">Loading stories...</div></div>
 <div class="ad-space">Advertisement</div>
 <div class="card"><h3>Create Post</h3><textarea id="postContent" placeholder="What's on your mind?" maxlength="5000"></textarea><input id="postImage" type="url" placeholder="Image URL (optional)"><select id="postMediaType"><option value="image">Image</option><option value="video">Video URL</option></select><input id="postLocation" placeholder="Location (optional)"><button onclick="createPost()">Publish Post</button></div>
 <div class="card"><h3>Community Feed</h3><div id="feed">Loading...</div></div>
</section>

<section id="discoverPage" class="page">
 <div class="card"><h3>Discover People</h3><input id="searchUsers" placeholder="Search name or username"><button onclick="searchPeople()">Search</button><div id="searchResults"></div></div>
</section>

<section id="walletPage" class="page">
 <div class="card"><h3>My Wallet</h3><div class="big" id="balance">₹0.00</div><p class="muted">Verified available balance</p><button onclick="loadWallet()">Refresh Balance</button></div>
 <div class="ad-space">Advertisement</div>
 <div class="card"><h3>Withdraw Money</h3><p class="muted">Minimum withdrawal ₹100</p><input id="withdrawAmount" type="number" min="100" max="100000" placeholder="Amount in ₹"><select id="withdrawMethod"><option value="UPI">UPI - PhonePe / Google Pay</option><option value="Bank">Bank Account</option></select><textarea id="withdrawDetails" placeholder="UPI ID or bank account details"></textarea><button onclick="withdraw()">Submit Withdrawal</button></div>
 <div class="card"><h3>Transaction History</h3><div id="transactions">Loading...</div></div>
 <div class="card"><h3>Withdrawal History</h3><div id="withdrawals">Loading...</div></div>
</section>

<section id="referPage" class="page">
 <div class="card"><h3>Refer & Earn</h3><p>Share your referral code with friends.</p><div class="big" id="referralCode">---</div><button onclick="copyReferral()">Copy Referral Code</button><p class="muted">Referral rewards are credited only after eligibility and verification. Referral code sharing alone does not credit money.</p></div>
</section>

<section id="inboxPage" class="page">
 <div class="card"><h3>Direct Messages</h3><input id="messageUserId" type="number" placeholder="Friend's User ID"><button onclick="openConversation()">Open Conversation</button><div id="conversation"></div><textarea id="messageText" placeholder="Write a message"></textarea><button onclick="sendMessage()">Send Message</button></div>
</section>

<section id="notificationsPage" class="page">
 <div class="card"><h3>Notifications</h3><button onclick="loadNotifications()">Refresh</button><button class="secondary" onclick="readAllNotifications()">Mark all read</button><div id="notifications"></div></div>
</section>

<section id="savedPage" class="page">
 <div class="card"><h3>Saved Posts</h3><button onclick="loadSaved()">Refresh</button><div id="savedPosts"></div></div>
</section>

<section id="profilePage" class="page">
 <div class="card"><h3>My Profile</h3><div id="profileInfo">Loading...</div><input id="editName" placeholder="Display name"><input id="editUsername" placeholder="Username"><input id="editAvatar" type="url" placeholder="Avatar image URL"><input id="editWebsite" placeholder="Website URL"><textarea id="editBio" maxlength="500" placeholder="Bio"></textarea><label><input id="privateAccount" type="checkbox" style="width:auto"> Private account</label><button onclick="saveProfile()">Save Profile</button><button class="danger" onclick="logout()">Logout</button></div>
</section>
</main>

<nav id="bottomNav" class="hidden">
 <button onclick="showPage('homePage');refreshHome()">🏠 Home</button>
 <button onclick="showPage('discoverPage')">🔎 Search</button>
 <button onclick="showPage('inboxPage')">💬 Chat</button>
 <button onclick="showPage('walletPage');loadWallet()">💰 Wallet</button>
 <button onclick="showPage('profilePage');loadProfile()">👤 Profile</button>
</nav>

<script>
const API="https://vinu-js-backend.onrender.com";
let token=localStorage.getItem("royal_token")||"";
let currentUser=null;
let activeChatUserId=null;

function message(text){document.getElementById("notice").textContent=text||"";}
function showPage(id){
 document.querySelectorAll(".page").forEach(p=>p.classList.remove("active"));
 document.getElementById(id).classList.add("active");message("");
}
function showRegister(){loginBox.classList.add("hidden");registerBox.classList.remove("hidden");message("");}
function showLogin(){registerBox.classList.add("hidden");loginBox.classList.remove("hidden");message("");}
function escapeHTML(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function safeUrl(v){try{const u=new URL(String(v));return ["https:","http:"].includes(u.protocol)?u.href:"";}catch{return "";}}
async function request(path,options={}){
 const headers={"Content-Type":"application/json",...(options.headers||{})};
 if(token)headers.Authorization="Bearer "+token;
 let response;
 try{response=await fetch(API+path,{...options,headers});}
 catch{throw new Error("Backend connection failed. Render service check karein.");}
 const data=await response.json().catch(()=>({message:"Invalid server response"}));
 if(!response.ok)throw new Error(data.message||data.error||"Request failed");
 return data;
}
function getArray(data,key){if(Array.isArray(data))return data;if(Array.isArray(data?.[key]))return data[key];return [];}

async function register(){
 try{
  const name=regName.value.trim(),email=regEmail.value.trim(),password=regPassword.value;
  if(!name||!email||password.length<8)throw new Error("Name, valid email and minimum 8 character password required.");
  const data=await request("/api/register",{method:"POST",body:JSON.stringify({name,email,password,username:regUsername.value.trim(),referralCode:regReferral.value.trim()})});
  token=data.token;localStorage.setItem("royal_token",token);await startApp();message("Registration successful!");
 }catch(e){message(e.message);}
}
async function login(){
 try{
  const data=await request("/api/login",{method:"POST",body:JSON.stringify({email:loginEmail.value.trim(),password:loginPassword.value})});
  token=data.token;localStorage.setItem("royal_token",token);await startApp();message("Login successful!");
 }catch(e){message(e.message);}
}
async function startApp(){
 const data=await request("/api/me");currentUser=data.user||data;
 document.getElementById("authPage").classList.remove("active");
 bottomNav.classList.remove("hidden");
 welcome.textContent="Welcome, "+(currentUser.name||currentUser.username||"Friend")+" 👋";
 referralCode.textContent=currentUser.referral_code||"Not available";
 fillProfileForm();showPage("homePage");
 await Promise.allSettled([loadFeed(),loadStories(),loadWallet(),loadNotifications()]);
}
function fillProfileForm(){
 editName.value=currentUser.name||"";editUsername.value=currentUser.username||"";
 editAvatar.value=currentUser.avatar||"";editWebsite.value=currentUser.website||"";
 editBio.value=currentUser.bio||"";privateAccount.checked=!!currentUser.is_private;
}
async function loadFeed(){
 const el=document.getElementById("feed");el.textContent="Loading posts...";
 try{
  const data=await request("/api/posts");const posts=getArray(data,"posts");
  if(!posts.length){el.textContent="No posts yet. Be the first to publish!";return;}
  el.innerHTML=posts.map(p=>{
   const img=safeUrl(p.image_url);const userId=Number(p.user_id||p.id);
   return `<div class="post"><div class="user-line"><b>${escapeHTML(p.name||p.username||"User")}</b>${p.verified?'<span class="pill">Verified</span>':""}</div>
   <p>${escapeHTML(p.content||"")}</p>${img?`<img src="${escapeHTML(img)}" loading="lazy" alt="Post media" onerror="this.style.display='none'">`:""}
   <p class="muted">${escapeHTML(p.location||"")} ${escapeHTML(p.created_at||"")}</p>
   <p>❤️ ${Number(p.likes_count??p.likes??0)} · 💬 ${Number(p.comments_count||0)}</p>
   <div class="actions">${token?`<button onclick="likePost(${Number(p.id)})">Like / Unlike</button><button class="secondary" onclick="savePost(${Number(p.id)})">Save</button><button class="secondary" onclick="showComments(${Number(p.id)})">Comments</button><button class="secondary" onclick="reportPost(${Number(p.id)})">Report</button>`:""}</div>
   <div id="comments-${Number(p.id)}"></div></div>`;
  }).join("");
 }catch(e){el.textContent=e.message;}
}
async function refreshHome(){await Promise.allSettled([loadFeed(),loadStories()]);}
async function createPost(){
 try{
  const content=postContent.value.trim(),image=postImage.value.trim();
  if(!content&&!image)throw new Error("Please write something or add a media URL.");
  if(image&&!safeUrl(image))throw new Error("Please enter a valid HTTP/HTTPS URL.");
  await request("/api/posts",{method:"POST",body:JSON.stringify({content,image_url:image,media_type:postMediaType.value,location:postLocation.value.trim()})});
  postContent.value="";postImage.value="";postLocation.value="";message("Post published.");await loadFeed();
 }catch(e){message(e.message);}
}
async function likePost(id){try{await request(`/api/posts/${id}/like`,{method:"POST"});await loadFeed();}catch(e){message(e.message);}}
async function savePost(id){try{await request(`/api/posts/${id}/save`,{method:"POST"});message("Post saved.");}catch(e){message(e.message);}}
async function showComments(id){
 const box=document.getElementById(`comments-${id}`);box.innerHTML="Loading comments...";
 try{
  const data=await request(`/api/posts/${id}/comments`);const comments=getArray(data,"comments");
  box.innerHTML=comments.map(c=>`<p class="muted"><b>${escapeHTML(c.username||c.name||"User")}</b>: ${escapeHTML(c.content)}</p>`).join("")+
   `<textarea id="commentText-${id}" placeholder="Write a comment"></textarea><button onclick="addComment(${id})">Comment</button>`;
 }catch(e){box.textContent=e.message;}
}
async function addComment(id){try{const content=document.getElementById(`commentText-${id}`).value.trim();if(!content)throw new Error("Write a comment first.");await request(`/api/posts/${id}/comments`,{method:"POST",body:JSON.stringify({content})});await showComments(id);}catch(e){message(e.message);}}
async function reportPost(id){const reason=prompt("Why are you reporting this post?");if(!reason)return;try{await request(`/api/posts/${id}/report`,{method:"POST",body:JSON.stringify({reason})});message("Report submitted.");}catch(e){message(e.message);}}

async function loadStories(){
 const el=document.getElementById("stories");if(!el)return;el.textContent="Loading stories...";
 try{const data=await request("/api/stories");const stories=getArray(data,"stories");
  el.innerHTML=stories.length?stories.map(s=>{const url=safeUrl(s.media_url);return `<div class="post"><b>${escapeHTML(s.username||s.name||"User")}</b><p>${escapeHTML(s.caption||"")}</p>${url?`<img class="story-img" src="${escapeHTML(url)}" alt="Story">`:""}<p class="muted">Expires: ${escapeHTML(s.expires_at||"")}</p><button onclick="viewStory(${Number(s.id)})">Mark viewed</button></div>`;}).join(""):"No active stories.";
 }catch(e){el.textContent=e.message;}
}
async function createStory(){try{const url=storyUrl.value.trim();if(!safeUrl(url))throw new Error("Enter a valid story media URL.");await request("/api/stories",{method:"POST",body:JSON.stringify({media_url:url,media_type:"image",caption:storyCaption.value.trim()})});storyUrl.value="";storyCaption.value="";message("Story added for 24 hours.");await loadStories();}catch(e){message(e.message);}}
async function viewStory(id){try{await request(`/api/stories/${id}/view`,{method:"POST"});message("Story marked viewed.");}catch(e){message(e.message);}}

async function loadWallet(){
 try{const data=await request("/api/wallet");balance.textContent="₹"+Number(data.balance??data.wallet?.balance??0).toFixed(2);
  const tx=getArray(data,"transactions");transactions.innerHTML=tx.length?tx.map(t=>`<div class="post">${escapeHTML(t.description)}<br>₹${escapeHTML(t.amount)}<p class="muted">${escapeHTML(t.type)} · ${escapeHTML(t.created_at)}</p></div>`).join(""):"No transactions yet";
  const wd=await request("/api/withdrawals");const list=getArray(wd,"withdrawals");withdrawals.innerHTML=list.length?list.map(w=>`<div class="post">₹${escapeHTML(w.amount)} · ${escapeHTML(w.method)}<p>Status: ${escapeHTML(w.status)}</p></div>`).join(""):"No withdrawals yet";
 }catch(e){transactions.textContent=e.message;withdrawals.textContent=e.message;}
}
async function withdraw(){
 try{const amount=Number(withdrawAmount.value),details=withdrawDetails.value.trim();if(!Number.isFinite(amount)||amount<100)throw new Error("Minimum withdrawal ₹100.");if(!details)throw new Error("Enter UPI or bank details.");
  const data=await request("/api/withdraw",{method:"POST",body:JSON.stringify({amount,method:withdrawMethod.value,account_details:details})});
  withdrawAmount.value="";withdrawDetails.value="";message(data.message||"Withdrawal request submitted. Payment is not automatic.");await loadWallet();
 }catch(e){message(e.message);}
}
async function copyReferral(){try{await navigator.clipboard.writeText(currentUser?.referral_code||"");message("Referral code copied.");}catch{message("Referral code: "+(currentUser?.referral_code||""));}}

async function searchPeople(){
 try{const q=searchUsers.value.trim();if(!q)throw new Error("Enter a name or username.");const data=await request("/api/users/search?q="+encodeURIComponent(q));const users=getArray(data,"users");
  searchResults.innerHTML=users.length?users.map(u=>`<div class="post"><b>${escapeHTML(u.name)}</b> <span class="muted">@${escapeHTML(u.username||"")}</span><p>${escapeHTML(u.bio||"")}</p><button onclick="followUser(${Number(u.id)})">Follow / Unfollow</button><button class="secondary" onclick="startChatWith(${Number(u.id)})">Message</button></div>`).join(""):"No users found.";
 }catch(e){message(e.message);}
}
async function followUser(id){try{const d=await request(`/api/users/${id}/follow`,{method:"POST"});message(d.following?"Following user.":"Unfollowed user.");}catch(e){message(e.message);}}
function startChatWith(id){message("User ID selected: "+id);messageUserId.value=id;activeChatUserId=id;openConversation();}
async function openConversation(){try{const id=Number(messageUserId.value);if(!id)throw new Error("Enter the other user's ID.");activeChatUserId=id;const data=await request(`/api/messages/${id}`);const msgs=getArray(data,"messages");conversation.innerHTML=msgs.map(m=>`<p class="post"><b>${Number(m.sender_id)===Number(currentUser.id)?"You":"Them"}:</b> ${escapeHTML(m.content)}<br><span class="muted">${escapeHTML(m.created_at)}</span></p>`).join("")||"No messages yet.";}catch(e){message(e.message);}}
async function sendMessage(){try{const content=messageText.value.trim();if(!activeChatUserId)throw new Error("Open a conversation first.");if(!content)throw new Error("Write a message.");await request("/api/messages",{method:"POST",body:JSON.stringify({receiver_id:activeChatUserId,content})});messageText.value="";await openConversation();}catch(e){message(e.message);}}
async function loadNotifications(){try{const data=await request("/api/notifications");const list=getArray(data,"notifications");notifications.innerHTML=list.length?list.map(n=>`<div class="post"><b>${escapeHTML(n.actor_name||"Activity")}</b> ${escapeHTML(n.message)}<p class="muted">${escapeHTML(n.created_at)} ${n.is_read?"· Read":"· New"}</p><button onclick="readNotification(${Number(n.id)})">Mark read</button></div>`).join(""):"No notifications yet.";}catch(e){notifications.textContent=e.message;}}
async function readNotification(id){try{await request(`/api/notifications/${id}/read`,{method:"PATCH"});await loadNotifications();}catch(e){message(e.message);}}
async function readAllNotifications(){try{await request("/api/notifications/read-all",{method:"POST"});await loadNotifications();}catch(e){message(e.message);}}
async function loadSaved(){try{const data=await request("/api/saved-posts");const list=getArray(data,"posts");savedPosts.innerHTML=list.length?list.map(p=>`<div class="post"><b>${escapeHTML(p.name||p.username||"User")}</b><p>${escapeHTML(p.content||"")}</p><button class="secondary" onclick="unsavePost(${Number(p.id)})">Remove saved</button></div>`).join(""):"No saved posts.";}catch(e){savedPosts.textContent=e.message;}}
async function unsavePost(id){try{await request(`/api/posts/${id}/save`,{method:"DELETE"});await loadSaved();}catch(e){message(e.message);}}
async function loadProfile(){if(!currentUser)return;profileInfo.innerHTML=`Name: ${escapeHTML(currentUser.name)}<br>Username: @${escapeHTML(currentUser.username||"")}<br>Email: ${escapeHTML(currentUser.email)}<br>User ID: ${escapeHTML(currentUser.id)}`;fillProfileForm();}
async function saveProfile(){try{const data=await request("/api/me",{method:"PATCH",body:JSON.stringify({name:editName.value.trim(),username:editUsername.value.trim(),avatar:editAvatar.value.trim(),website:editWebsite.value.trim(),bio:editBio.value.trim(),is_private:privateAccount.checked})});currentUser=data.user||data;await loadProfile();message("Profile updated.");}catch(e){message(e.message);}}
function logout(){localStorage.removeItem("royal_token");token="";currentUser=null;bottomNav.classList.add("hidden");showPage("authPage");showLogin();message("Logged out.");}
async function initialize(){if(!token)return;try{await startApp();}catch(e){localStorage.removeItem("royal_token");token="";currentUser=null;bottomNav.classList.add("hidden");showPage("authPage");message("Please login again: "+e.message);}}
initialize();
</script>
</body>
</html>
