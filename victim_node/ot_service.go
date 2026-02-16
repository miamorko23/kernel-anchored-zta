package main

import (
    "fmt"
    "net"
    "os"
    "time"
)

func main() {
    // Listen on TCP 5020 - Mimicking a SCADA/Modbus service
    listener, err := net.Listen("tcp", ":5020")
    if err != nil {
        fmt.Println("ERR: Cannot listen:", err)
        os.Exit(1)
    }
    defer listener.Close()
    fmt.Println("[*] WORKLOAD: Listening on TCP 5020 (Identity Locked)")

    for {
        conn, err := listener.Accept()
        if err != nil { continue }
        
        // Log connection
        fmt.Println("[+] Connection accepted from", conn.RemoteAddr())
        conn.Write([]byte("DATA_ACK: Industrial PLC State - SECURE\n"))
        conn.Close()
        time.Sleep(10 * time.Millisecond)
    }
}
