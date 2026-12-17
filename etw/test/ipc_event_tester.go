package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	winio "github.com/Microsoft/go-winio"
	"github.com/fatih/color"
)

const (
	LISTENER_TIMEOUT      = 15 // seconds
	ETW_PIPE              = "\\\\.\\pipe\\em_etw"
	COMMANDS_PIPE         = "\\\\.\\pipe\\em_cmd"
	TM_TYPE_EMPTY_VALUE   = 0
	TM_TYPE_FILE_EVENT    = 2
	TM_TYPE_REG_EVENT     = 3
	TM_HEADER_SIZE        = 32
	TM_MAX_DATA_SIZE      = 67624 - TM_HEADER_SIZE
	PARAMETER_HEADER_SIZE = 60 + 4 + 8
	FILE_EVENT_SIZE       = 4 + 260 + 4 + 4 + 8 // 4 byte padding after attributeCount

	ETW_CMD_SHUTDOWN     = 1
	ETW_CMD_PLIST_ADD    = 2
	ETW_CMD_PLIST_REMOVE = 3
	ETW_CMD_PLIST_PING   = 4

	FILE_CREATE = 12
	FILE_DELETE = 26
	FILE_READ   = 15
	FILE_WRITE  = 16

	REG_CREATE_KEY    = 1
	REG_OPEN_KEY      = 2
	REG_DELETE_KEY    = 3
	REG_SET_KEY_VALUE = 5
	REG_CLOSE_KEY     = 13

	PARAMETER_ANSISTRING  = 1
	PARAMETER_POINTER     = 3
	PARAMETER_POINTER_ARR = 30
	PARAMETER_UINT32      = 4
	PARAMETER_UINT32_ARR  = 40
	PARAMETER_UINT64      = 5
	PARAMETER_UINT64_ARR  = 50
	PARAMETER_BOOLEAN     = 6
	PARAMETER_BOOLEAN_ARR = 60
	PARAMETER_BYTES       = 7
)

type TelemetryHeader struct {
	Pid       uint32
	Tid       uint32
	Type      uint32
	EventId   uint32
	DataSize  uint64
	TimeStamp int64
}

type EtwCmd struct {
	Type         uint32
	MajorVersion uint16
	MinorVersion uint16
	DataSize     uint64
}

type Parameter struct {
	Name   string
	Type   uint32
	Size   uint64
	Buffer []byte
}

type FileEventData struct {
	TargetPath string
	Action     uint32
	Parameters map[string]Parameter
}

type FileEventHeader struct {
	Action             uint32
	Path               [260]byte
	AttributeCount     uint32
	TotalAttributeSize uint64
}

type RegEventHeader struct {
	Action             uint32
	Path               [260]byte
	AttributeCount     uint32
	TotalAttributeSize uint64
}

type RegEventData struct {
	Path       string
	Action     uint32
	KeyName    string
	Value      []byte
	Parameters map[string]Parameter
}

var (
	cmdConn   net.Conn
	cmdConnMu sync.Mutex
)

/*
func etwListener(wg *sync.WaitGroup, terminate chan struct{}) {
	defer wg.Done()
	retryDelay := 3
	for {
		select {
		case <-terminate:
			return
		default:
			// Connect to ETW consumer's pipe
			conn, err := winio.DialPipe(ETW_PIPE, nil)
			if err != nil {
				//color.Red("[etw] Failed to connect to ETW pipe: %v\n", err)
				//color.Yellow("[etw] Retrying in %vs...\n", retryDelay)
				time.Sleep(time.Duration(retryDelay) * time.Second)
				continue
			}
			color.Green("[etw] Connected to ETW consumer pipe\n")
			etwConn = conn

			wg.Add(1)
			go telemetryHandler(conn, wg, terminate)
		}
	}
}
*/
// Function to accept ETW pipe connections. Error is returned ONLY if it failed to create pipe.
func etwListener(wg *sync.WaitGroup, ctx context.Context) error {
	defer wg.Done()
	fmt.Println("[debug] etwlistener")
	// needs to be inside so listener can be closed
	l, err := winio.ListenPipe(ETW_PIPE, nil)
	if err != nil {
		return err
	}
	defer l.Close()
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		conn, err := l.Accept()
		if err != nil {
			time.Sleep(time.Duration(3) * time.Second)
			continue
		}
		/*conn, err := AcceptConnWithTimeout(ctx, l, LISTENER_TIMEOUT)
		if err != nil {
			if err == context.DeadlineExceeded { // timeout: retry
				continue
			} else if err == context.Canceled { // shutdown signal
				return nil
			}
			color.Red("\n[!] Failed to accept ETW connection: %v\n", err)
			continue
		}*/

		color.Green("[etw] Connected to ETW consumer pipe\n")
		wg.Add(1)
		go telemetryHandler(conn, wg, ctx)
	}
}

// handle individual connection
func telemetryHandler(conn net.Conn, wg *sync.WaitGroup, ctx context.Context) {
	defer wg.Done()
	defer conn.Close()
	color.Green("[telemetry] Client connected!\n")
	for {
		if ctx.Err() != nil {
			return // shutdown signal with cancel
		}
		conn.SetReadDeadline(time.Now().Add(1 * time.Second))

		//* first read the header to get size and type of data
		var tmHeader TelemetryHeader
		tmhBuf := make([]byte, TM_HEADER_SIZE)
		_, err := io.ReadFull(conn, tmhBuf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if err == io.EOF {
				//yellow.Log("[telemetry] Client disconnected (EOF)")
				return
			}
			color.Red("[telemetry] Failed to read telemetry header\n")
			color.Red("\tError: %v\n", err)
			return
		}

		err = binary.Read(bytes.NewReader(tmhBuf), binary.LittleEndian, &tmHeader)
		if err != nil {
			color.Red("[telemetry] binary.Read failed on buffer: %v\n", err)
			continue
		}
		//fmt.Printf("Header - PID: %d, Type: %d, TimeStamp: %d, DataSize: %d\n",
		//tmHeader.Pid, tmHeader.Type, tmHeader.TimeStamp, tmHeader.DataSize)

		// skip garbage data
		if tmHeader.Type > 10 || tmHeader.DataSize > TM_MAX_DATA_SIZE {
			color.Red("[telemetry] Invalid header - Type: %d, DataSize: %d (max: %d)",
				tmHeader.Type, tmHeader.DataSize, TM_MAX_DATA_SIZE)
			continue
		}
		if tmHeader.Type == TM_TYPE_EMPTY_VALUE {
			continue
		}

		if tmHeader.DataSize <= 0 {
			color.Yellow("[telemetry] Warning: Data size: %d", int(tmHeader.DataSize))
		}

		//fmt.Println("\n[debug] New packet! TELEMETRY_HEADER:")
		//fmt.Printf("\tpid: %d\n\ttype: %d\n\tdataSize: %d\n\ttimeStamp: %d\n\n", tmHeader.Pid, tmHeader.Type, tmHeader.DataSize, tmHeader.TimeStamp)

		//* now read the actual data which comes after the header
		dataBuf := make([]byte, tmHeader.DataSize)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = io.ReadFull(conn, dataBuf)
		if err != nil {
			color.Red("[telemetry] Failed to read data of telemetry packet.\n")
			color.Red("\tError: %v\n", err)
			continue
		}

		//* this will add it to process' history and handle logging
		tmHeader.Log(dataBuf)
	}
}

func commandListener(wg *sync.WaitGroup, ctx context.Context) error {
	defer wg.Done()
	l, err := winio.ListenPipe(COMMANDS_PIPE, nil)
	if err != nil {
		return fmt.Errorf("Failed to start command pipe: %v", err)
	}
	defer l.Close()

	// this is a loop, because then if ETW consumer crashes, connection can be restored
	// it can be assumed no one else can connect due to handshake (implemented in future)
	fmt.Println("[debug] commandlistener")
	for {
		if ctx.Err() != nil { // shutdown signal
			return ctx.Err()
		}

		conn, err := l.Accept()
		if err != nil {
			time.Sleep(time.Duration(3) * time.Second)
		}

		cmdConnMu.Lock()
		if cmdConn != nil {
			cmdConn.Close()
		}
		cmdConn = conn
		cmdConnMu.Unlock()
		color.Green("[etw] Connected to command pipe\n")
	}
}

// interpret raw c ansi string as a go string
func ReadAnsiString(data []byte) string {
	n := 0
	for ; n < len(data); n++ {
		if data[n] == 0 {
			break // null terminator
		}
	}
	return string(data[:n])
}

// This method will log telemetry packet to file on disk (logFile), add it to process history,
// and print it out if printLog is enabled. It will also launch further action if needed
func (header TelemetryHeader) Log(dataBuf []byte) {
	stars := "*******************************************************************************************"
	switch header.Type {
	case TM_TYPE_FILE_EVENT:
		//? first comes etw header, it tells you how many parameters come after it
		var (
			event  FileEventData
			cursor = 0
		)

		/*
			// this reads FILE_EVENT struct, doesnt exist anymore in v4
			event.Action = binary.LittleEndian.Uint32(dataBuf[0:4])
			cursor += 4
			event.TargetPath = ReadAnsiString(dataBuf[cursor : cursor+260])
			cursor += 260
			attributeCount := binary.LittleEndian.Uint32(dataBuf[cursor : cursor+4])
			cursor += 4 + 4 // 4 byte padding, because size_t has to align with 8
			totalAttributeSize := binary.LittleEndian.Uint64(dataBuf[cursor : cursor+8])
			cursor += 8
		*/

		//fmt.Printf("attributeCount: %d\n\ttotalAttributeSize: %d\n", attributeCount, totalAttributeSize)
		//if attributeCount > 0 && totalAttributeSize > 0 {
		if len(dataBuf) > 0 {
			event.Parameters = make(map[string]Parameter)
			params := ParseParameters(dataBuf[cursor:])
			if params == nil {
				return
			}
			for _, p := range params {
				event.Parameters[p.Name] = p
			}
		}

		fmt.Printf("\n%s\n\n", stars)
		//* debug test print
		switch event.Action {
		case FILE_CREATE:
			color.Green("[+] File CREATE event on %s", event.TargetPath)
		case FILE_READ:
			color.Green("[+] File READ event on %s", event.TargetPath)
		case FILE_WRITE:
			color.Green("[+] File WRITE event on %s", event.TargetPath)
		case FILE_DELETE:
			color.Green("[+] File DELETE event on %s", event.TargetPath)
		default:
			color.Green("[+] UNKNOWN file event (%d) on %s", event.Action, event.TargetPath)
		}
		if len(event.Parameters) == 0 {
			fmt.Println("\tNo parameters.")
		} else {
			PrintParameters(event.Parameters)
		}
		fmt.Printf("\n%s\n", stars)

		/*case TM_TYPE_REG_EVENT:
		//? first comes etw header, it tells you how many parameters come after it
		var (
			event  RegEventData
			cursor = 0
		)

		event.Action = binary.LittleEndian.Uint32(dataBuf[0:4])
		cursor += 4
		event.Path = ReadAnsiString(dataBuf[cursor : cursor+260])
		cursor += 260
		attributeCount := binary.LittleEndian.Uint32(dataBuf[cursor : cursor+4])
		cursor += 4 + 4
		totalAttributeSize := binary.LittleEndian.Uint64(dataBuf[cursor : cursor+8])
		cursor += 8

		if attributeCount <= 0 || totalAttributeSize <= 0 || int(totalAttributeSize) > len(dataBuf) {
			return
		}
		event.Parameters = make(map[string]Parameter)
		params := ParseParameters(dataBuf[cursor:])
		if params == nil {
			return
		}
		for _, p := range params {
			event.Parameters[p.Name] = p
		}

		fmt.Printf("\n%s\n\n", stars)
		//* debug test print
		switch event.Action {
		case REG_CREATE_KEY:
			color.Green("[+] Registry CREATE KEY event on %s", event.Path)
			//fmt.Println("[debug] memory layout of data packet (excludes TELEMETRY_HEADER):")
			//DumpPacket(dataBuf)

			//fmt.Printf("[debug] memory layout of just the parameters\n")
			//DumpPacket(dataBuf[FILE_EVENT_SIZE:])

		case REG_OPEN_KEY:
			color.Green("[+] Registry OPEN KEY event on %s", event.Path)
		case REG_DELETE_KEY:
			color.Green("[+] Registry DELETE KEY event on %s", event.Path)
		case REG_SET_KEY_VALUE:
			color.Green("[+] Registry SET KEY VALUE event on %s", event.Path)
		case REG_CLOSE_KEY:
			color.Green("[+] Registry CLOSE KEY event on %s", event.Path)
		}
		PrintParameters(event.Parameters)
		fmt.Printf("\n%s\n", stars)*/
	}
}

func SendTrackCmd(conn net.Conn, pids []uint32) error {
	if conn == nil {
		return fmt.Errorf("pipe not initialized")
	}

	header := EtwCmd{
		Type:     ETW_CMD_PLIST_ADD,
		DataSize: uint64(len(pids) * 4), // DWORD 4 byte values
	}

	packet := new(bytes.Buffer)
	err := binary.Write(packet, binary.LittleEndian, header)
	if err != nil {
		return fmt.Errorf("Failed to write header into packet: %v", err)
	}

	// you might want to rewrite this with []byte and putuint for better efficiency (less allocs)
	for _, pid := range pids {
		err = binary.Write(packet, binary.LittleEndian, pid)
		if err != nil {
			return fmt.Errorf("Failed to write list of pids into packet: %v", err)
		}
	}
	//* send packet
	cmdConnMu.Lock()
	n, err := conn.Write(packet.Bytes())
	cmdConnMu.Unlock()
	if err != nil {
		return fmt.Errorf("Failed to send packet to ETW consumer: %v", err)
	}
	if n < packet.Len() {
		return fmt.Errorf("Partial write to ETW consumer (%d/%d)", n, packet.Len())
	}
	return nil
}

func SendUntrackCmd(conn net.Conn, pids []uint32) error {
	if conn == nil {
		return fmt.Errorf("pipe not initialized")
	}

	header := EtwCmd{
		Type:     ETW_CMD_PLIST_REMOVE,
		DataSize: uint64(len(pids) * 4), // DWORD 4 byte values
	}

	packet := new(bytes.Buffer)
	err := binary.Write(packet, binary.LittleEndian, header)
	if err != nil {
		return fmt.Errorf("Failed to write header into packet: %v", err)
	}

	// you might want to rewrite this with []byte and putuint for better efficiency (less allocs)
	for _, pid := range pids {
		err = binary.Write(packet, binary.LittleEndian, pid)
		if err != nil {
			return fmt.Errorf("Failed to write list of pids into packet: %v", err)
		}
	}
	//* send packet
	cmdConnMu.Lock()
	n, err := conn.Write(packet.Bytes())
	cmdConnMu.Unlock()
	if err != nil {
		return fmt.Errorf("Failed to send packet to ETW consumer: %v", err)
	}
	if n < packet.Len() {
		return fmt.Errorf("Partial write to ETW consumer (%d/%d)", n, packet.Len())
	}
	return nil
}

func SendShutdownCmd(conn net.Conn) error {
	if conn == nil {
		return fmt.Errorf("pipe not initialized")
	}

	var header EtwCmd
	header.Type = ETW_CMD_SHUTDOWN

	packet := new(bytes.Buffer)
	err := binary.Write(packet, binary.LittleEndian, header)
	if err != nil {
		return fmt.Errorf("Failed to write header into packet: %v", err)
	}

	//* send packet
	cmdConnMu.Lock()
	n, err := conn.Write(packet.Bytes())
	cmdConnMu.Unlock()
	if err != nil {
		return fmt.Errorf("Failed to send packet to ETW consumer: %v", err)
	}
	if n < packet.Len() {
		return fmt.Errorf("Partial write to ETW consumer (%d/%d)", n, packet.Len())
	}
	return nil
}

func main() {
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	wg.Add(2)
	//TODO: check errors in pipe creation
	go etwListener(&wg, ctx)
	go commandListener(&wg, ctx)

	g := color.New(color.FgGreen, color.Bold)
	for {
		g.Print(" $ ")
		reader := bufio.NewReader(os.Stdin)
		command, _ := reader.ReadString('\n')
		command = strings.TrimSpace(command)
		if command == "" {
			continue
		}
		tokens := strings.Fields(command)

		switch tokens[0] {
		case "exit", "quit", "q":
			cancel()
			wg.Wait()
			return
		case "shutdown", "close":
			SendShutdownCmd(cmdConn)
		case "track", "add":
			if len(tokens) < 2 {
				color.Red("Not enough args")
				continue
			}
			pid, err := strconv.Atoi(tokens[1])
			if err != nil {
				color.Red("Failed to convert %s to integer: %v", tokens[1], err)
				continue
			}

			SendTrackCmd(cmdConn, []uint32{uint32(pid)})
		case "untrack", "remove", "del":
			if len(tokens) < 2 {
				color.Red("Not enough args")
				continue
			}
			pid, err := strconv.Atoi(tokens[1])
			if err != nil {
				color.Red("Failed to convert %s to integer: %v", tokens[1], err)
				continue
			}

			SendUntrackCmd(cmdConn, []uint32{uint32(pid)})
		}
	}
}

func DumpPacket(packet []byte) {
	for i, b := range packet {
		if i%16 == 0 {
			fmt.Printf("\n\t")
		}
		fmt.Printf("%02X ", b)
	}
	fmt.Printf("\n")
}

func PrintParameters(params map[string]Parameter) {
	for _, param := range params {
		fmt.Printf("\t%s: ", param.Name)
		switch param.Type {
		case PARAMETER_ANSISTRING:
			fmt.Printf("%s\n", ReadAnsiString(param.Buffer))
		case PARAMETER_UINT32:
			fmt.Printf("%d\n", binary.LittleEndian.Uint32(param.Buffer))
		case PARAMETER_BOOLEAN:
			if binary.LittleEndian.Uint32(param.Buffer) == 0 {
				fmt.Printf("FALSE\n")
			} else {
				fmt.Printf("TRUE\n")
			}
		case PARAMETER_POINTER:
			fmt.Printf("0x%x\n", binary.LittleEndian.Uint64(param.Buffer))
		default:
			fmt.Printf("unknown type (%d)\n", param.Type)
		}
		//fmt.Println("[debug] parameter buffer dump:")
		//DumpPacket(param.Buffer)
	}
}

// Outer function that will parse every parameter in provided data buffer.
// Name must not be null-terminated. Size must be size in bytes. Header portion must be null-terminated.
func ParseParameters(data []byte) []Parameter {
	var params []Parameter
	cursor := 0
	for cursor < len(data) {
		parameter := ReadAnsiString(data[cursor:])
		cursor += len(parameter) + 1 // +1 because null-terminator occupies one byte after

		// -1 so you wont get out of bounds error, but prevent off-by-one error.
		param, err := ParseSingleParameter(parameter, data[cursor-1:])
		if err != nil || param.Buffer == nil {
			if err != nil {
				color.Red("\n[!] Failed to parse parameter: %v", err)
			}
			if len(parameter) == 0 {
				break // prevent infinite loop
			}
			continue
		}
		cursor += len(param.Buffer)
		params = append(params, param)
	}
	return params
}

func ParseSingleParameter(header string, data []byte) (Parameter, error) {
	var (
		param   Parameter
		isArray = false
	)

	// skip empty reads. minimum possible size of header is 3 (a:b)
	if header == "" || len(header) < 2 {
		return Parameter{}, nil
	}
	ptype := header[:1]
	parts := strings.Split(header[1:], "/")
	// non-array types should have only one string in head (no "/")
	if len(parts) > 1 {
		if len(parts[1]) == 0 {
			return Parameter{}, fmt.Errorf("invalid header: size (%s)", header)
		}
		param.Name = parts[0]
		size, err := strconv.Atoi(parts[1])
		if err != nil {
			return Parameter{}, fmt.Errorf("failed to read size into integer: %v (%s)", err, header)
		}
		// add array defined bytes into the parameter buffer
		param.Buffer = append([]byte(nil), data[:size]...)
		isArray = true
	} else {
		param.Name = header[1:]
	}

	param.Type = GetParameterType(ptype, isArray)

	// remove possible null-terminator from first byte
	if len(data) > 0 && data[0] == '\000' {
		data = data[1:]
	}
	if !isArray { // now get data buffer if it wasnt array
		switch int(param.Type) {
		case PARAMETER_ANSISTRING:
			str := ReadAnsiString(data)
			param.Buffer = append([]byte(nil), data[:len(str)+1]...)
		case PARAMETER_BOOLEAN, PARAMETER_UINT32:
			param.Buffer = append([]byte(nil), data[:4]...)
		case PARAMETER_UINT64, PARAMETER_POINTER:
			param.Buffer = append([]byte(nil), data[:8]...)
		}
	}
	return param, nil
}

func GetParameterType(ptype string, isArray bool) uint32 {
	switch ptype[0] {
	case 's':
		return uint32(PARAMETER_ANSISTRING)
	case 'x':
		return uint32(PARAMETER_BYTES)
	case 'd':
		if isArray {
			return uint32(PARAMETER_UINT32_ARR)
		}
		return uint32(PARAMETER_UINT32)
	case 'q':
		if isArray {
			return uint32(PARAMETER_UINT64_ARR)
		}
		return uint32(PARAMETER_UINT64)
	case 'p':
		if isArray {
			return uint32(PARAMETER_POINTER_ARR)
		}
		return uint32(PARAMETER_POINTER)
	case 'b':
		if isArray {
			return uint32(PARAMETER_BOOLEAN_ARR)
		}
		return uint32(PARAMETER_BOOLEAN)
	}
	return 0
}

// Use this in place of Accept method, to include timeouts
func AcceptConnWithTimeout(ctx context.Context, listener net.Listener, timeout time.Duration) (net.Conn, error) {
	// child context with timeout (inherits same cancel as parent context)
	acceptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	connChan := make(chan net.Conn, 1)
	errChan := make(chan error, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			errChan <- err
		} else {
			connChan <- conn
		}
		fmt.Println("[debug] exiting accept goroutine")
	}()

	select {
	// This is either shutdown signal with cancel, or timeout
	case <-acceptCtx.Done():
		listener.Close()
		fmt.Printf("[debug] closed listener")
		// caller needs to check if err == context.DeadlineExceeded
		return nil, acceptCtx.Err()
	case conn := <-connChan:
		return conn, nil
	case err := <-errChan:
		return nil, err
	}
}
