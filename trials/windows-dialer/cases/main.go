// Each line that this prints is "ok" or "FAIL", and a name.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var client = &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 20 * time.Second}

func get(url string) (string, error) {
	answer, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer answer.Body.Close()
	data, err := io.ReadAll(answer.Body)
	return string(data), err
}

func check(name string, good bool, what any) {
	if good {
		fmt.Println("ok go", name)
	} else {
		fmt.Println("FAIL go", name, what)
	}
}

func main() {
	text, err := get("http://api.trial.test/")
	if len(os.Args) > 1 {
		check("child", text == "hello from api.trial.test", err)
		return
	}
	check("http", text == "hello from api.trial.test", err)
	start := time.Now()
	text, err = get("http://other.trial.test/")
	check("denied", err != nil && time.Since(start) < 5*time.Second, text)
	text, err = get("http://203.0.113.5/")
	check("address", text == "hello from 203.0.113.5", err)
	text, err = get("http://api.trial.test/big")
	check("big", len(text) == 20480000, err)
	var wait sync.WaitGroup
	var lock sync.Mutex
	bad := []any{}
	for at := range 100 {
		wait.Go(func() {
			body := fmt.Sprint("n", at)
			answer, err := client.Post("http://api.trial.test/echo", "text/plain", strings.NewReader(body))
			var data []byte
			if err == nil {
				data, err = io.ReadAll(answer.Body)
				answer.Body.Close()
			}
			if string(data) != body {
				lock.Lock()
				bad = append(bad, err)
				lock.Unlock()
			}
		})
	}
	wait.Wait()
	check("100 at once", len(bad) == 0, bad)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("own")) }))
	text, err = get(server.URL)
	check("own server", text == "own", err)
	text, err = get("http://localhost:8123/")
	check("listed port of this machine", text == "hello from localhost:8123", err)
	connection, err := net.Dial("tcp", "mail.trial.test:25")
	if err == nil {
		line := make([]byte, 100)
		n, _ := connection.Read(line)
		check("server speaks first", bytes.HasPrefix(line[:n], []byte("220 ready")), line[:n])
	} else {
		check("server speaks first", false, err)
	}
	own, _ := os.Executable()
	out, err := exec.Command(own, "child").CombinedOutput()
	check("starts go", strings.HasPrefix(string(out), "ok go child"), string(out))
}
