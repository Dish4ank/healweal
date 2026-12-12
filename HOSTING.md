# HealWeal ko apni website ki tarah internet par chalana

Is tareeke se HealWeal ka apna direct link banega, jaise `https://healweal.onrender.com`.
Ise koi bhi seedha browser mein khol sakega. Na Claude login chahiye, na claude.ai.

Yeh sab muft (free) mein ho jaata hai. Lagbhag 20–30 minute lagenge.

Aapko 3 muft account chahiye:
1. **GitHub**: code rakhne ke liye (github.com)
2. **Neon**: database ke liye, jahan saare hospitals ka data rahega (neon.tech)
3. **Render**: website chalane ke liye (render.com)

---

## Step 1: Code GitHub par daalo

1. github.com par account banao aur login karo.
2. Upar right mein **+** → **New repository** dabao.
3. Naam do `healweal`, **Private** chuno, aur **Create repository** dabao.
4. Naye page par **"uploading an existing file"** link dabao.
5. `D:\claud\hospital-website` folder se ye cheezein khinchkar daal do:
   - `index.html`, `logo-full.png`, `logo-icon.png`, `package.json`, `.gitignore`, `HOSTING.md`
   - `backend` folder ke andar ki ye files, `backend/` folder ke saath:
     `server.js`, `store.js`, `seed.js`, `seed-data.json`, `package.json`, `package-lock.json`, `.env.example`, `.gitignore`
6. **Commit changes** dabao.

> ⚠️ **`backend/.env` kabhi upload mat karna.** Usmein aapke secret password hain.
> `node_modules` aur `backend/data` folder bhi mat daalna.

## Step 2: Database banao (Neon)

1. neon.tech par account banao.
2. **Create project** dabao. Naam do `healweal` aur region **Singapore** chuno, kyunki woh India ke paas hai.
3. **Connection string** copy karo. Woh aisi dikhegi:
   `postgresql://user:password@ep-xxxx.ap-southeast-1.aws.neon.tech/neondb?sslmode=require`
4. Ise sambhaal kar rakho. Yeh bhi ek password hai, kisi ko mat dena.

## Step 3: Website chalao (Render)

1. render.com par **GitHub se** login karo.
2. **New +** → **Web Service** dabao, aur apni `healweal` repository chuno.
3. Ye bharo:
   - **Runtime:** Node
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Instance type:** Free
4. **Environment Variables** mein ye jodo:

| Key | Value |
|---|---|
| `NODE_ENV` | `development` (testing ke liye; neeche SMS wala hissa padho) |
| `OTP_SECRET` | 64 akshar ki random string (neeche dekho) |
| `JWT_SECRET` | ek aur, alag 64 akshar ki random string |
| `DATABASE_URL` | Step 2 wali Neon connection string |
| `ADMIN_USER` | `admin` |
| `ADMIN_PASSWORD` | apna mazboot password, kam se kam 10 akshar |
| `SMS_PROVIDER` | `console` (testing) |
| `SEED_ON_EMPTY` | `1` (sample hospital aur doctor pehli baar daal dega) |

Random string banane ke liye apne computer mein ye command chalao, aur har baar alag string aayegi:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

5. **Create Web Service** dabao. 2–3 minute mein upar aapka link aa jaayega, jaise
   **`https://healweal.onrender.com`**. Yahi aapki website ka direct URL hai. 🎉

## Step 4: Pehli baar login

1. Link kholo → neeche **Staff** → `ADMIN_USER` aur `ADMIN_PASSWORD` se login karo.
2. **Admin → Staff accounts** mein har hospital ke staff ka alag account banao.
3. **Admin → Add a hospital** se apne asli hospital jodo, aur sample hospital ka data badal do.

## Asli SMS OTP chalu karna (zaroori, asli mareezon se pehle)

`SMS_PROVIDER=console` mein OTP screen par hi dikh jaata hai. Matlab koi bhi kisi ka bhi number daalkar file khol sakta hai. **Isliye tab tak sirf sample data rakho.**

Asli mareezon ke liye:
1. MSG91 ya Fast2SMS par account banao. India mein OTP SMS ke liye DLT registration bhi lagta hai, jismein provider madad karta hai.
2. Render ke Environment mein `SMS_PROVIDER` badlo (`msg91` ya `fast2sms`) aur unki key daalo, jaise `MSG91_AUTH_KEY` + `MSG91_TEMPLATE_ID` ya `FAST2SMS_API_KEY`.
3. `NODE_ENV` ko `production` kar do. Tab console OTP band ho jaayega.

## Dhyan rakhne wali baatein

- **Free Render** 15 minute koi na khole to so jaata hai. Agli baar kholne mein lagbhag 50 second lagte hain. Hamesha tez chahiye to Render ka paid plan lo (lagbhag $7/mahina).
- **Apna naam (domain)** jaise `healweal.in` chahiye to domain kharido (lagbhag ₹500–1000/saal). Phir Render → Settings → **Custom Domain** mein jodo.
- Server sirf **ek instance** par chalana hai. Render ka free plan waise bhi ek hi chalata hai.
- Asli mareezon ka data rakhne se pehle bharat ke health-data niyam (DPDP Act) ke baare mein jaankari le lena.

## Apne computer par chalana (test ke liye)

```powershell
cd D:\claud\hospital-website\backend
npm install
npm run seed
npm start
```

Phir browser mein `http://localhost:3000` kholo. Staff login `backend/.env` ke `ADMIN_USER` / `ADMIN_PASSWORD` se hota hai.
