import { useEffect, useState } from 'react';
import { io } from 'socket.io-client';
import { API_URL, getAccessToken } from './apiClient';

/** Single shared Socket.IO connection for the whole dashboard — pages subscribe to the events
 * they care about rather than each opening their own connection. */
export const socket = io(API_URL, {
  transports: ['websocket', 'polling'],
  autoConnect: false,
  auth: (callback) => callback({ token: getAccessToken() ?? '' })
});

export function useConnectionStatus(): boolean {
  const [connected, setConnected] = useState(socket.connected);

  useEffect(() => {
    const onConnect = () => setConnected(true);
    const onDisconnect = () => setConnected(false);
    const syncAuthentication = () => {
      setConnected(socket.connected);
      if (getAccessToken()) {
        if (!socket.connected) socket.connect();
      } else {
        socket.disconnect();
      }
    };
    socket.on('connect', onConnect);
    socket.on('disconnect', onDisconnect);
    window.addEventListener('siem-auth-changed', syncAuthentication);
    syncAuthentication();
    return () => {
      socket.off('connect', onConnect);
      socket.off('disconnect', onDisconnect);
      window.removeEventListener('siem-auth-changed', syncAuthentication);
    };
  }, []);

  return connected;
}
