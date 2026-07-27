import { useEffect, useState } from 'react';
import { io } from 'socket.io-client';
import { API_URL, getAccessToken } from './apiClient';

/** Single shared Socket.IO connection for the whole dashboard — pages subscribe to the events
 * they care about rather than each opening their own connection. */
export const socket = io(API_URL, {
  transports: ['websocket', 'polling'],
  autoConnect: false,
  reconnection: true,
  reconnectionAttempts: Infinity,
  reconnectionDelay: 1000,
  reconnectionDelayMax: 30_000,
  auth: (callback) => callback({ token: getAccessToken() ?? '' })
});

export type LiveConnectionStatus = 'connected' | 'reconnecting' | 'disconnected';

export function useConnectionStatus(): LiveConnectionStatus {
  const [status, setStatus] = useState<LiveConnectionStatus>(socket.connected ? 'connected' : 'disconnected');

  useEffect(() => {
    const onConnect = () => setStatus('connected');
    const onDisconnect = () => setStatus(getAccessToken() ? 'reconnecting' : 'disconnected');
    const onReconnectAttempt = () => setStatus('reconnecting');
    const onConnectError = () => setStatus(getAccessToken() ? 'reconnecting' : 'disconnected');
    const syncAuthentication = () => {
      setStatus(socket.connected ? 'connected' : getAccessToken() ? 'reconnecting' : 'disconnected');
      if (getAccessToken()) {
        if (!socket.connected) socket.connect();
      } else {
        socket.disconnect();
      }
    };
    socket.on('connect', onConnect);
    socket.on('disconnect', onDisconnect);
    socket.io.on('reconnect_attempt', onReconnectAttempt);
    socket.on('connect_error', onConnectError);
    window.addEventListener('siem-auth-changed', syncAuthentication);
    syncAuthentication();
    return () => {
      socket.off('connect', onConnect);
      socket.off('disconnect', onDisconnect);
      socket.io.off('reconnect_attempt', onReconnectAttempt);
      socket.off('connect_error', onConnectError);
      window.removeEventListener('siem-auth-changed', syncAuthentication);
    };
  }, []);

  return status;
}
