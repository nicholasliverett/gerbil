package relay

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/fosrl/gerbil/logger"
)

type TCPProxyServer struct {
	addr string
	base *UDPProxyServer

	listener net.Listener
}

func NewTCPProxyServer(addr string, base *UDPProxyServer) *TCPProxyServer {
	return &TCPProxyServer{
		addr: addr,
		base: base,
	}
}

func (s *TCPProxyServer) Start() error {
	if s.base == nil {
		return fmt.Errorf("tcp relay requires udp relay base")
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln
	logger.Info("TCP relay server listening on %s", s.addr)

	go s.acceptLoop()
	return nil
}

func (s *TCPProxyServer) Stop() error {
	if s.listener == nil {
		return nil
	}
	return s.listener.Close()
}

func (s *TCPProxyServer) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *TCPProxyServer) handleConn(conn net.Conn) {
	defer conn.Close()

	tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		logger.Error("Unexpected TCP remote address type: %T", conn.RemoteAddr())
		return
	}

	clientAddr := &net.UDPAddr{IP: tcpAddr.IP, Port: tcpAddr.Port}
	clientKey := clientAddr.String()
	s.base.SetTCPResponseWriter(clientKey, func(payload []byte) error {
		return writeFramedPacket(conn, payload)
	})
	defer s.base.RemoveResponseWriter(clientKey)

	for {
		payload, err := readFramedPacket(conn)
		if err != nil {
			if err != io.EOF {
				logger.Debug("TCP relay read error from %s: %v", clientKey, err)
			}
			return
		}

		// Determine packet type by inspecting the first byte.
		if len(payload) > 0 && payload[0] >= 1 && payload[0] <= 4 {
			// Process as a WireGuard packet.
			s.base.handleWireGuardPacket(payload, clientAddr)
			continue
		}

		// Process as an encrypted hole punch message
		var encMsg EncryptedHolePunchMessage
		if err := json.Unmarshal(payload, &encMsg); err != nil {
			logger.Error("Error unmarshaling encrypted message: %v", err)
			continue
		}

		if encMsg.EphemeralPublicKey == "" {
			logger.Error("Received malformed message without ephemeral key")
			continue
		}

		decryptedData, err := s.base.decryptMessage(encMsg)
		if err != nil {
			logger.Error("Failed to decrypt message: %v", err)
			continue
		}

		var msg HolePunchMessage
		if err := json.Unmarshal(decryptedData, &msg); err != nil {
			logger.Error("Error unmarshaling decrypted message: %v", err)
			continue
		}

		endpoint := ClientEndpoint{
			NewtID:            msg.NewtID,
			OlmID:             msg.OlmID,
			Token:             msg.Token,
			IP:                clientAddr.IP.String(),
			Port:              clientAddr.Port,
			Timestamp:         time.Now().Unix(),
			ReachableAt:       s.base.ReachableAt,
			ExitNodePublicKey: s.base.privateKey.PublicKey().String(),
			ClientPublicKey:   msg.PublicKey,
		}
		logger.Debug("Created endpoint from TCP remoteAddr %s: IP=%s, Port=%d", clientAddr.String(), endpoint.IP, endpoint.Port)
		s.base.notifyServer(endpoint)
		s.base.clearSessionsForIP(endpoint.IP)
	}
}

func readFramedPacket(conn net.Conn) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}

	size := binary.BigEndian.Uint32(lenBuf[:])
	if size == 0 || size > 65535 {
		return nil, fmt.Errorf("invalid frame size: %d", size)
	}

	packet := make([]byte, size)
	if _, err := io.ReadFull(conn, packet); err != nil {
		return nil, err
	}
	return packet, nil
}

func writeFramedPacket(conn net.Conn, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
}
