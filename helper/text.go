package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"
)

type words struct{ th, en string }

var texts = map[string]words{
	"title":       {"โปรแกรมช่วยเซ็นด้วย YubiKey ของประทับ", "Prathap helper for signing with a YubiKey"},
	"ask_server":  {"ที่อยู่เว็บ: ", "Site address: "},
	"ask_code":    {"รหัสจับคู่ (ขอได้ที่หน้าใบรับรอง): ", "Pairing code (from the certificates page): "},
	"bad_server":  {"ที่อยู่ไม่ถูกต้อง ต้องขึ้นต้นด้วย https://", "That address will not work. It must start with https://"},
	"pair_failed": {"จับคู่ไม่ได้: %v", "Pairing failed: %v"},
	"bad_code":    {"รหัสจับคู่ผิดหรือหมดอายุ ขอรหัสใหม่แล้วลองอีกครั้ง", "The code is wrong or has expired. Get a new one and try again."},
	"paired":      {"จับคู่กับ %s แล้ว", "Paired with %s"},
	"unpaired":    {"เว็บนี้ยกเลิกการเชื่อมกับเครื่องนี้แล้ว เปิดโปรแกรมใหม่เพื่อจับคู่อีกครั้ง", "The site has disconnected this computer. Start again to pair it."},
	"forgot":      {"ลบการจับคู่ออกจากเครื่องนี้แล้ว", "The pairing has been removed from this computer"},
	"no_key":      {"ไม่พบ YubiKey เสียบแล้วโปรแกรมจะหาให้เอง", "No YubiKey found. Plug it in; it is picked up by itself."},
	"no_service":  {"อ่านเครื่องอ่านบัตรไม่ได้: %v", "The smart card service is not available: %v"},
	"no_certs":    {"พบ YubiKey แต่ไม่มีใบรับรองที่ใช้เซ็นได้", "Found a YubiKey, but no certificate on it can sign"},
	"found":       {"ใบรับรองใน YubiKey:", "Certificates on the YubiKey:"},
	"ready":       {"พร้อมเซ็น เปิดหน้าต่างนี้ทิ้งไว้ กด Ctrl+C เพื่อปิด", "Ready. Leave this window open. Press Ctrl+C to stop."},
	"offline":     {"ติดต่อเว็บไม่ได้ จะลองใหม่เรื่อย ๆ: %v", "The site cannot be reached, still trying: %v"},
	"online":      {"ติดต่อเว็บได้แล้ว", "Connected again"},
	"ask_sign":    {"มีคำขอเซ็นเอกสาร", "A document is waiting for your signature"},
	"ask_certify": {"มีคำขอรับรองเอกสาร", "A document is waiting to be certified"},
	"document":    {"เอกสาร", "Document"},
	"code":        {"รหัส", "Code"},
	"reason":      {"เหตุผล", "Reason"},
	"certificate": {"ใบรับรอง", "Certificate"},
	"compare":     {"เช็กว่ารหัสตรงกับบนหน้าเว็บ ถ้าไม่ตรงหรือไม่ได้เป็นคนสั่ง กด Enter โดยไม่ใส่ PIN เพื่อปฏิเสธ", "Check that the code matches the web page. If it does not, or you did not ask for this, press Enter without a PIN to decline."},
	"pin":         {"PIN ของ YubiKey: ", "YubiKey PIN: "},
	"touch":       {"ถ้าไฟที่ YubiKey กะพริบ ให้แตะ", "Touch the YubiKey if it blinks"},
	"done":        {"เซ็นแล้ว", "Signed"},
	"declined":    {"ปฏิเสธแล้ว ไม่มีอะไรถูกเซ็น", "Declined. Nothing was signed."},
	"wrong_pin":   {"PIN ผิด เหลืออีก %d ครั้งก่อนถูกล็อก", "Wrong PIN. Attempts left before it locks: %d"},
	"last_try":    {"หยุดไว้ก่อน เพราะถ้าผิดอีก PIN จะถูกล็อก เช็ก PIN ด้วยโปรแกรมของ Yubico ก่อน", "Stopping here, because one more mistake locks the PIN. Check it with Yubico's own software first."},
	"blocked":     {"PIN ถูกล็อก ใช้ PUK ปลดล็อกด้วยโปรแกรมของ Yubico", "The PIN is locked. Unlock it with the PUK in Yubico's own software."},
	"missing":     {"ไม่พบ YubiKey ที่มีใบรับรองใบนี้", "The YubiKey with this certificate is not plugged in"},
	"refused":     {"ไม่เซ็นให้ เพราะข้อมูลที่ส่งมาไม่ใช่ลายเซ็นเอกสาร PDF: %v", "Refused, because this is not a PDF signature request: %v"},
	"sign_failed": {"เซ็นไม่ได้: %v", "Signing failed: %v"},
	"too_late":    {"คำขอนี้หมดเวลาหรือถูกยกเลิกแล้ว", "This request has expired or was cancelled"},
	"press_enter": {"กด Enter เพื่อปิดหน้าต่าง", "Press Enter to close this window"},
	"save_failed": {"บันทึกการจับคู่ไม่ได้: %v", "The pairing could not be saved: %v"},
	"no_terminal": {"ต้องเปิดในหน้าต่างเทอร์มินัล เพื่อใส่ PIN", "Run this in a terminal window, so that you can enter the PIN"},
}

var thai = true

func setLanguage(choice string) {
	if choice == "" {
		choice = systemLanguage()
	}
	thai = strings.HasPrefix(strings.ToLower(choice), "th")
}

func environmentLanguage() string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}
	return ""
}

func say(key string, values ...any) string {
	entry := texts[key]
	text := entry.en
	if thai {
		text = entry.th
	}
	if len(values) > 0 {
		return fmt.Sprintf(text, values...)
	}
	return text
}

// plain removes anything that could move the cursor or hide text, because names and reasons
// come from outside.
func plain(text string) string {
	kept := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, text)
	if runes := []rune(kept); len(runes) > 160 {
		return string(runes[:160]) + "…"
	}
	return kept
}
