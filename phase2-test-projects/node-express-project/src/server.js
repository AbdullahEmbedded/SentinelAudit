const express = require('express');

const app = express();
const PORT = 3000;

app.use(express.json());

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', service: 'sample-express-api' });
});

app.get('/api/message', (req, res) => {
  res.json({ message: 'Hello from sample Express server' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server listening on port ${PORT}`);
  });
}

module.exports = app;
