# 𓆩 TEAM INTEL 𓆪 | WhatsApp MD Pairing Portal

A modern, premium, mobile-first WhatsApp MD Bot pairing website powered by a Baileys-based backend API.

## ✨ Features

- Premium dark-themed UI.
- Mobile-first responsive design.
- WhatsApp pairing code generation.
- 8-character pairing code display.
- Live pairing code countdown.
- One-click copy pairing code.
- API online/offline status monitoring.
- Live server statistics.
- Automatic statistics refresh every 30 seconds.
- Customizable white-label branding.
- Inline toast notifications.
- No registration required.
- No API key required.
- No build tools or dependencies.

## ⚙️ Configuration

All branding is managed from the `CONFIG` block at the very beginning of `index.html`.

```javascript
const CONFIG = {
  brandName: "YOUR BRAND NAME",
  bannerImageUrl: "YOUR BANNER IMAGE URL",
  ownerNumber: "YOUR WHATSAPP NUMBER",
  ownerName: "YOUR NAME",
  channelLink: "YOUR WHATSAPP CHANNEL LINK",
  backendUrl: "https://web-production-4abfe.up.railway.app"
};
```

Change these values to customize the website for your brand.

**Note:** The banner image URL is sent to the backend as brand metadata. It is not displayed on the website.

## 🚀 Deployment

This project is completely static and requires no build process.

### Deploy on Vercel

1. Download `index.html`.
2. Create a new project on Vercel.
3. Upload or import the project containing `index.html`.
4. Deploy the project.

No npm installation or framework configuration is required.

## 🔌 API Endpoints

Backend:

`https://web-production-4abfe.up.railway.app`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | API health status |
| GET | `/api/stats` | Server statistics |
| POST | `/api/pair` | Generate WhatsApp pairing code |

### Pairing Request

```json
{
  "number": "249125064241",
  "brand": {
    "name": "YOUR BRAND",
    "banner": "YOUR BANNER URL",
    "owner": "249125064241",
    "ownerName": "YOUR NAME",
    "channel": "YOUR CHANNEL LINK"
  }
}
```

### Successful Response

```json
{
  "code": "AB12CD34",
  "number": "249125064241",
  "expiresIn": 120
}
```

## 🛠️ Technologies

- HTML5
- CSS3
- Vanilla JavaScript
- Fetch API
- REST API
- Baileys-based WhatsApp backend

## 📱 Compatibility

Designed for mobile devices and modern desktop browsers.

## 📄 License

Choose and add an appropriate license before distributing this project.

---

**Developed for TEAM INTEL**

*Simple. Modern. White-label.*
