package batch_mail

import (
	"fmt"
	"strings"
	texttpl "text/template"

	"github.com/gogf/gf/v2/encoding/ghtml"
	"github.com/gogf/gf/v2/encoding/gjson"
	"github.com/gogf/gf/v2/encoding/gurl"
	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/os/gtime"
	"github.com/gogf/gf/v2/text/gstr"
	"github.com/gogf/gf/v2/util/gconv"
)

// 邮件模板可用的函数。
//
// 以前用 gview.New() 渲染，它自带 include（按路径读取并解析任意文件）、dump 等内置函数，
// 模板作者或经由二次渲染注入的数据可以读出 .env、签名密钥等文件。这里改用标准库
// text/template，只注册纯计算类函数：比较与字符串函数照搬 gview 的实现（MIT），
// 保持旧模板的写法可用；不提供任何访问文件、网络或进程环境的函数。

// 链接类函数从渲染数据里取值：URL 作为数据传入，永远不拼进模板源码。
const (
	linkKeyUnsubscribe = "UnsubscribeURL"
	linkKeyConfirm     = "ConfirmURL"
	linkKeyResubscribe = "ResubscribeLink"
)

func linkFromData(key string) func(data ...interface{}) string {
	return func(data ...interface{}) string {
		if len(data) == 0 {
			return ""
		}
		switch m := data[0].(type) {
		case g.Map:
			if v, ok := m[key].(string); ok {
				return v
			}
		case map[string]string:
			return m[key]
		}
		return ""
	}
}

func templateFuncMap() texttpl.FuncMap {
	return texttpl.FuncMap{
		// 业务函数
		"get": func(m interface{}, key string) interface{} {
			switch v := m.(type) {
			case map[string]string:
				return v[key]
			case g.Map:
				return v[key]
			}
			return ""
		},
		linkKeyUnsubscribe: linkFromData(linkKeyUnsubscribe),
		linkKeyConfirm:     linkFromData(linkKeyConfirm),
		linkKeyResubscribe: linkFromData(linkKeyResubscribe),

		// 与 gview 一致的宽松比较：先按字符串比，两边都是数字时按数值比
		"eq": func(value interface{}, others ...interface{}) bool {
			s := gconv.String(value)
			for _, v := range others {
				if s == gconv.String(v) {
					return true
				}
			}
			return false
		},
		"ne": func(value, other interface{}) bool { return gconv.String(value) != gconv.String(other) },
		"lt": func(value, other interface{}) bool { return compareLoose(value, other) < 0 },
		"le": func(value, other interface{}) bool { return compareLoose(value, other) <= 0 },
		"gt": func(value, other interface{}) bool { return compareLoose(value, other) > 0 },
		"ge": func(value, other interface{}) bool { return compareLoose(value, other) >= 0 },
		"compare": func(value1, value2 interface{}) int {
			return strings.Compare(gconv.String(value1), gconv.String(value2))
		},

		// 文本与编码
		"text":       func(html interface{}) string { return ghtml.StripTags(gconv.String(html)) },
		"html":       func(html interface{}) string { return ghtml.Entities(gconv.String(html)) },
		"htmlencode": func(html interface{}) string { return ghtml.Entities(gconv.String(html)) },
		"encode":     func(html interface{}) string { return ghtml.Entities(gconv.String(html)) },
		"htmldecode": func(html interface{}) string { return ghtml.EntitiesDecode(gconv.String(html)) },
		"decode":     func(html interface{}) string { return ghtml.EntitiesDecode(gconv.String(html)) },
		"url":        func(s interface{}) string { return gurl.Encode(gconv.String(s)) },
		"urlencode":  func(s interface{}) string { return gurl.Encode(gconv.String(s)) },
		"urldecode": func(s interface{}) string {
			content, err := gurl.Decode(gconv.String(s))
			if err != nil {
				return ""
			}
			return content
		},
		"date": func(format interface{}, timestamp ...interface{}) string {
			t := int64(0)
			if len(timestamp) > 0 {
				t = gconv.Int64(timestamp[0])
			}
			if t == 0 {
				t = gtime.Timestamp()
			}
			return gtime.NewFromTimeStamp(t).Format(gconv.String(format))
		},
		"substr": func(start, end, str interface{}) string {
			return gstr.SubStrRune(gconv.String(str), gconv.Int(start), gconv.Int(end))
		},
		"strlimit": func(length, suffix, str interface{}) string {
			return gstr.StrLimitRune(gconv.String(str), gconv.Int(length), gconv.String(suffix))
		},
		"concat": func(str ...interface{}) string {
			var b strings.Builder
			for _, v := range str {
				b.WriteString(gconv.String(v))
			}
			return b.String()
		},
		"replace": func(search, replace, str interface{}) string {
			return gstr.Replace(gconv.String(str), gconv.String(search), gconv.String(replace), -1)
		},
		"highlight": func(key, color, str interface{}) string {
			return gstr.Replace(gconv.String(str), gconv.String(key),
				fmt.Sprintf(`<span style="color:%v;">%v</span>`, ghtml.Entities(gconv.String(color)), key))
		},
		"hidestr": func(percent, hide, str interface{}) string {
			return gstr.HideStr(gconv.String(str), gconv.Int(percent), gconv.String(hide))
		},
		"toupper": func(str interface{}) string { return gstr.ToUpper(gconv.String(str)) },
		"tolower": func(str interface{}) string { return gstr.ToLower(gconv.String(str)) },
		"nl2br":   func(str interface{}) string { return gstr.Nl2Br(gconv.String(str)) },
		"json": func(value interface{}) (string, error) {
			b, err := gjson.Marshal(value)
			return string(b), err
		},
		"map": func(value ...interface{}) map[string]interface{} {
			if len(value) > 0 {
				return gconv.Map(value[0])
			}
			return map[string]interface{}{}
		},

		// 算术
		"plus": func(value interface{}, deltas ...interface{}) string {
			result := gconv.Float64(value)
			for _, v := range deltas {
				result += gconv.Float64(v)
			}
			return gconv.String(result)
		},
		"minus": func(value interface{}, deltas ...interface{}) string {
			result := gconv.Float64(value)
			for _, v := range deltas {
				result -= gconv.Float64(v)
			}
			return gconv.String(result)
		},
		"times": func(value interface{}, values ...interface{}) string {
			result := gconv.Float64(value)
			for _, v := range values {
				result *= gconv.Float64(v)
			}
			return gconv.String(result)
		},
		"divide": func(value interface{}, values ...interface{}) string {
			result := gconv.Float64(value)
			for _, v := range values {
				d := gconv.Float64(v)
				if d == 0 {
					return "0"
				}
				result /= d
			}
			return gconv.String(result)
		},
	}
}

func compareLoose(value, other interface{}) int {
	s1 := gconv.String(value)
	s2 := gconv.String(other)
	if gstr.IsNumeric(s1) && gstr.IsNumeric(s2) {
		a, b := gconv.Float64(value), gconv.Float64(other)
		switch {
		case a < b:
			return -1
		case a > b:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(s1, s2)
}
