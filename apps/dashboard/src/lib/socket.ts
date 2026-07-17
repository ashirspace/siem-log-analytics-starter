import { useEffect, useState } from 'react';
import { io } from 'socket.io-client';
import { API_URL } from '../api';

/** Single shared Socket.IO connection for the whole dashboard — pages subscribe to the events
 * they care about rather than each opening their own connection. */
export const socket = io(API_URL, { transports: ['websocket', 'polling'] });

export function useConnectionStatus(): boolean {
  const [connected, setConnected] = useState(socket.connected);

  useEffect(() => {
    const onConnect = () => setConnected(true);
    const onDisconnect = () => setConnected(false);
    socket.on('connect', onConnect);
    socket.on('disconnect', onDisconnect);
    return () => {
      socket.off('connect', onConnect);
      socket.off('disconnect', onDisconnect);
    };
  }, []);

  return connected;
}
