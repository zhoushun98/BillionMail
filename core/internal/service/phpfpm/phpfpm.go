package phpfpm

import (
	"context"
	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/util/gconv"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/tomasen/fcgi_client"
)

// PHPFpmHandlerConfig holds the configuration for the PHP-FPM handler.
type PHPFpmHandlerConfig struct {
	Network string // Network type (tcp, unix)
	Addr    string // Address of the FastCGI server
	Root    string // Document root for PHP files
	Static  string // Serve static files directly
}

// PHPFpmHandlerFactory creates a handler function for PHP-FPM.
func PHPFpmHandlerFactory(config PHPFpmHandlerConfig) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		// 先规范化（去掉 %2f 解码出的尾斜杠、重复斜杠、. 与 ..），后面所有判断都基于规范化结果
		filePath := cleanRequestPath(r.Get("any").String())

		// 配置、日志、源码库、隐藏文件等服务端目录：既不下载也不执行
		if isForbiddenPath(filePath) {
			r.Response.WriteHeader(404)
			return
		}

		// Serve static files directly
		if !strings.HasSuffix(filePath, ".php") {
			// 只放行白名单里的静态资源扩展名，其余（.inc/.json/.md/无扩展名等）一律 404
			if !isServableStatic(filePath) {
				r.Response.WriteHeader(404)
				return
			}

			// First, get the absolute path of the static directory
			absFilePath, err := filepath.Abs(config.Static)

			g.Log().Debug(context.Background(), "absFilePath:", absFilePath)

			if err != nil {
				g.Log().Error(context.Background(), "Failed to get absolute path:", err)
				r.Response.WriteStatus(500)
				return
			}

			// Second, get the absolute path of the requested file
			absPath := filepath.Join(absFilePath, filePath)

			g.Log().Debug(context.Background(), "after absPath:", absPath)

			// Prevent directory traversal attacks
			if !strings.HasPrefix(absPath, absFilePath) {
				g.Log().Error(context.Background(), "Directory traversal attempt:", absPath)
				r.Response.WriteStatus(403)
				return
			}

			r.Response.ServeFile(filepath.Join(config.Static, filePath))
			return
		}

		https := "off"
		if r.GetSchema() == "https" {
			https = "on"
		}

		// Get the remote address and port
		remoteAddr, port, _ := net.SplitHostPort(r.RemoteAddr)

		// Create environment variables for FastCGI
		env := map[string]string{
			"SCRIPT_FILENAME":   filepath.Join(config.Root, filePath),
			"REQUEST_METHOD":    r.Method,
			"SCRIPT_NAME":       filePath,
			"REQUEST_URI":       r.RequestURI,
			"QUERY_STRING":      r.URL.RawQuery,
			"CONTENT_TYPE":      r.Header.Get("Content-Type"),
			"CONTENT_LENGTH":    r.Header.Get("Content-Length"),
			"REMOTE_ADDR":       remoteAddr,
			"SERVER_NAME":       r.Host,
			"SERVER_PORT":       port,
			"SERVER_PROTOCOL":   r.Proto,
			"HTTPS":             https,
			"REQUEST_TIME":      gconv.String(time.Now().Unix()),
			"PATH_INFO":         filePath,
			"DOCUMENT_ROOT":     config.Root,
			"GATEWAY_INTERFACE": "CGI/1.1",
			"SERVER_SOFTWARE":   "gf",
		}

		// Add all HTTP headers to environment with HTTP_ prefix
		for headerName, headerValues := range r.Header {
			if len(headerValues) > 0 {
				headerName = strings.ReplaceAll(strings.ToUpper(headerName), "-", "_")
				if headerName != "CONTENT_TYPE" && headerName != "CONTENT_LENGTH" {
					env["HTTP_"+headerName] = headerValues[0]
				}
			}
		}

		// Connect to FastCGI server
		fc, err := fcgiclient.Dial(config.Network, config.Addr)
		if err != nil {
			g.Log().Error(context.Background(), "FastCGI connection failed:", err)
			return
		}
		defer fc.Close()

		// Send request to FastCGI server
		resp, err := fc.Request(env, r.Body)
		if err != nil {
			g.Log().Error(context.Background(), "FastCGI request failed:", err)
			return
		}
		defer resp.Body.Close()

		// Set the response status code
		r.Response.WriteHeader(resp.StatusCode)

		// Copy headers from PHP response to our response
		for key, values := range resp.Header {
			for _, value := range values {
				r.Response.Header().Add(key, value)
			}
		}

		// Copy response body
		_, err = io.Copy(r.Response.BufferWriter, resp.Body)
		if err != nil {
			g.Log().Error(context.Background(), "FastCGI response failed:", err)
			return
		}
	}
}
