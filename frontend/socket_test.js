const { io } = require('socket.io-client');
const socket = io('http://127.0.0.1:5000', {
  path: '/socket.io',
  transports: ['websocket','polling'],
  reconnection: false,
});
socket.on('connect', () => {
  console.log('connected', socket.id);
  socket.disconnect();
});
socket.on('connect_error', (err) => {
  console.error('connect_error', err.message);
  process.exit(1);
});
socket.on('disconnect', (reason) => {
  console.log('disconnected', reason);
  process.exit(0);
});
setTimeout(() => {
  console.error('timeout');
  process.exit(1);
}, 5000);
