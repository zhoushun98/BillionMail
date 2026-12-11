package phpfpm

import (
	"path"
	"strings"
)

// cleanRequestPath 把路由参数规范化成以 "/" 开头的干净路径。
//
// 必须先规范化再做任何判断：GoFrame 会把 %2f 解码成 "/"，
// "config.inc.php%2f" 到这里是 "config.inc.php/"，不规范化的话
// 后缀判断认为它不是 .php，就会把 PHP 源码当静态文件原样吐出去。
// path.Clean 会去掉尾斜杠、合并重复斜杠、消解 "." 和 ".."（且不会越过根）。
func cleanRequestPath(raw string) string {
	p := path.Clean("/" + raw)
	if p == "/" {
		return "/index.php"
	}

	return p
}

// forbiddenTopDirs 对齐 Roundcube 自带 .htaccess 的拒绝规则：
// 这些目录只给服务端用，既不能当静态文件下载，也不能被直接执行。
var forbiddenTopDirs = map[string]struct{}{
	"bin":       {},
	"config":    {},
	"installer": {},
	"logs":      {},
	"sql":       {},
	"temp":      {},
	"tests":     {},
	"vendor":    {},
}

// forbiddenProgramDirs 是 program/ 下只供 include 的目录。
var forbiddenProgramDirs = map[string]struct{}{
	"actions":      {},
	"include":      {},
	"lib":          {},
	"localization": {},
	"steps":        {},
}

// isForbiddenPath 判断规范化后的路径是否落在敏感位置：
// 隐藏文件/目录（.git、.htaccess、.env 等）以及上面列出的服务端目录。
func isForbiddenPath(p string) bool {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")

	for _, s := range segs {
		if strings.HasPrefix(s, ".") {
			return true
		}
	}

	first := strings.ToLower(segs[0])
	if _, ok := forbiddenTopDirs[first]; ok {
		return true
	}

	if first == "program" && len(segs) > 1 {
		if _, ok := forbiddenProgramDirs[strings.ToLower(segs[1])]; ok {
			return true
		}
	}

	return false
}

// staticExts 是静态分支允许直接返回的扩展名白名单。
// 用白名单而不是「不是 .php 就放行」：.inc、.sql、.json、.md、.bak、无扩展名等
// 都可能带配置或源码，一律不出。
var staticExts = map[string]struct{}{
	".css":   {},
	".js":    {},
	".mjs":   {},
	".map":   {},
	".png":   {},
	".jpg":   {},
	".jpeg":  {},
	".gif":   {},
	".svg":   {},
	".ico":   {},
	".webp":  {},
	".bmp":   {},
	".woff":  {},
	".woff2": {},
	".ttf":   {},
	".eot":   {},
	".otf":   {},
	".mp3":   {},
	".wav":   {},
	".ogg":   {},
	".html":  {},
	".htm":   {},
}

// isServableStatic 判断规范化后的路径能否作为静态文件返回。
func isServableStatic(p string) bool {
	_, ok := staticExts[strings.ToLower(path.Ext(p))]

	return ok
}
