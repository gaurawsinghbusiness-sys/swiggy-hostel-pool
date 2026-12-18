const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (req, res) => {
  res.json({ ok: true, version: '5.0.0', app: 'Swiggy Hostel Pool (Live Realistic Demo)' });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Swiggy Hostel Pool v5 (Live Realistic Demo) running at http://localhost:${PORT}`);
});
