//go:build windows

package windowsinstaller

import (
	"unsafe"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
)

var (
	setupColorBrand        = win.RGB(21, 94, 239)
	setupColorBrandDark    = win.RGB(14, 70, 184)
	setupColorBrandPressed = win.RGB(12, 56, 148)
	setupColorBrandSoft    = win.RGB(235, 243, 255)
	setupColorSurface      = win.RGB(247, 249, 252)
	setupColorBorder       = win.RGB(215, 222, 232)
	setupColorText         = win.RGB(20, 30, 48)
	setupColorMuted        = win.RGB(82, 94, 112)
	setupColorSidebarMuted = win.RGB(196, 218, 255)
	setupColorWhite        = win.RGB(255, 255, 255)
	setupColorDisabled     = win.RGB(148, 163, 184)
	setupColorError        = win.RGB(190, 30, 45)
)

type setupTheme struct {
	highContrast bool

	backgroundBrush win.HBRUSH
	sidebarBrush    win.HBRUSH
	softBrush       win.HBRUSH
	surfaceBrush    win.HBRUSH
	borderBrush     win.HBRUSH
	primaryBrush    win.HBRUSH
	primaryHotBrush win.HBRUSH
	primaryDown     win.HBRUSH
	disabledBrush   win.HBRUSH

	bodyFont        win.HFONT
	labelFont       win.HFONT
	headingFont     win.HFONT
	brandFont       win.HFONT
	eyebrowFont     win.HFONT
	codeFont        win.HFONT
	sidebarFont     win.HFONT
	sidebarBoldFont win.HFONT

	ownedBrushes []win.HBRUSH
	ownedFonts   []win.HFONT
}

func newSetupTheme() *setupTheme {
	theme := &setupTheme{highContrast: highContrastEnabled()}
	if theme.highContrast {
		theme.backgroundBrush, _ = win.GetSysColorBrush(co.COLOR_WINDOW)
		theme.sidebarBrush = theme.backgroundBrush
		theme.softBrush = theme.backgroundBrush
		theme.surfaceBrush = theme.backgroundBrush
		theme.borderBrush, _ = win.GetSysColorBrush(co.COLOR_WINDOWFRAME)
		theme.primaryBrush, _ = win.GetSysColorBrush(co.COLOR_HIGHLIGHT)
		theme.primaryHotBrush = theme.primaryBrush
		theme.primaryDown = theme.primaryBrush
		theme.disabledBrush, _ = win.GetSysColorBrush(co.COLOR_GRAYTEXT)
	} else {
		theme.createBrandBrushes()
	}

	theme.bodyFont = theme.newFont("Segoe UI", 15, co.FW_NORMAL)
	theme.labelFont = theme.newFont("Segoe UI", 15, co.FW_SEMIBOLD)
	theme.headingFont = theme.newFont("Segoe UI", 25, co.FW_BOLD)
	theme.brandFont = theme.newFont("Segoe UI", 24, co.FW_BOLD)
	theme.eyebrowFont = theme.newFont("Segoe UI", 13, co.FW_SEMIBOLD)
	theme.codeFont = theme.newFont("Consolas", 22, co.FW_SEMIBOLD)
	theme.sidebarFont = theme.newFont("Segoe UI", 14, co.FW_NORMAL)
	theme.sidebarBoldFont = theme.newFont("Segoe UI", 14, co.FW_SEMIBOLD)
	return theme
}

func (t *setupTheme) createBrandBrushes() {
	t.backgroundBrush = t.newBrush(setupColorWhite, co.COLOR_WINDOW)
	t.sidebarBrush = t.newBrush(setupColorBrandDark, co.COLOR_HIGHLIGHT)
	t.softBrush = t.newBrush(setupColorBrandSoft, co.COLOR_WINDOW)
	t.surfaceBrush = t.newBrush(setupColorSurface, co.COLOR_WINDOW)
	t.borderBrush = t.newBrush(setupColorBorder, co.COLOR_WINDOWFRAME)
	t.primaryBrush = t.newBrush(setupColorBrand, co.COLOR_HIGHLIGHT)
	t.primaryHotBrush = t.newBrush(setupColorBrandDark, co.COLOR_HIGHLIGHT)
	t.primaryDown = t.newBrush(setupColorBrandPressed, co.COLOR_HIGHLIGHT)
	t.disabledBrush = t.newBrush(setupColorDisabled, co.COLOR_GRAYTEXT)
}

type highContrastSettings struct {
	size          uint32
	flags         uint32
	defaultScheme uintptr
}

func highContrastEnabled() bool {
	settings := highContrastSettings{}
	settings.size = uint32(unsafe.Sizeof(settings))
	if err := win.SystemParametersInfo(co.SPI_GETHIGHCONTRAST, settings.size, unsafe.Pointer(&settings), 0); err != nil {
		return false
	}
	return settings.flags&1 != 0
}

func (t *setupTheme) newBrush(color win.COLORREF, fallback co.COLOR) win.HBRUSH {
	brush, err := win.CreateBrushIndirect(&win.LOGBRUSH{Style: co.BRS_SOLID, Color: color})
	if err == nil {
		t.ownedBrushes = append(t.ownedBrushes, brush)
		return brush
	}
	brush, _ = win.GetSysColorBrush(fallback)
	return brush
}

func (t *setupTheme) newFont(face string, pointHeight int, weight co.FW) win.HFONT {
	fontSpec := win.LOGFONT{
		Height:        int32(ui.DpiY(-pointHeight)),
		Weight:        weight,
		CharSet:       co.CHARSET_DEFAULT,
		OutPrecision:  co.OUT_PRECIS_DEFAULT,
		ClipPrecision: co.CLIP_PRECIS_DEFAULT,
		Quality:       co.QUALITY_CLEARTYPE,
	}
	fontSpec.SetFaceName(face)
	fontSpec.SetPitch(co.PITCH_DEFAULT)
	fontSpec.SetFamily(co.FF_DONTCARE)
	font, err := win.CreateFontIndirect(&fontSpec)
	if err == nil {
		t.ownedFonts = append(t.ownedFonts, font)
		return font
	}
	return 0
}

func (t *setupTheme) close() {
	for _, font := range t.ownedFonts {
		_ = font.DeleteObject()
	}
	for _, brush := range t.ownedBrushes {
		_ = brush.DeleteObject()
	}
}

func setControlFont(control win.HWND, font win.HFONT) {
	if font == 0 {
		return
	}
	_, _ = control.SendMessage(co.WM_SETFONT, win.WPARAM(font), 1)
}

func (t *setupTheme) apply(w *setupWindow) {
	setControlFont(w.brand.Hwnd(), t.brandFont)
	setControlFont(w.sidebarCaption.Hwnd(), t.eyebrowFont)
	setControlFont(w.stepOne.Hwnd(), t.sidebarBoldFont)
	setControlFont(w.stepTwo.Hwnd(), t.sidebarFont)
	setControlFont(w.stepThree.Hwnd(), t.sidebarFont)
	setControlFont(w.sidebarFooter.Hwnd(), t.sidebarFont)
	setControlFont(w.trust.Hwnd(), t.eyebrowFont)
	setControlFont(w.heading.Hwnd(), t.headingFont)
	setControlFont(w.intro.Hwnd(), t.bodyFont)
	setControlFont(w.action.Hwnd(), t.labelFont)
	setControlFont(w.remove.Hwnd(), t.labelFont)
	setControlFont(w.status.Hwnd(), t.labelFont)
	setControlFont(w.detail.Hwnd(), t.bodyFont)
	setControlFont(w.activationCode.Hwnd(), t.codeFont)
	setControlFont(w.copyCode.Hwnd(), t.labelFont)
	setControlFont(w.copyLog.Hwnd(), t.bodyFont)
	setControlFont(w.close.Hwnd(), t.labelFont)

	if !t.highContrast {
		_, _ = w.progress.Hwnd().SendMessage(co.PBM_SETBARCOLOR, 0, win.LPARAM(setupColorBrand))
		_, _ = w.progress.Hwnd().SendMessage(co.PBM_SETBKCOLOR, 0, win.LPARAM(setupColorSurface))

		_ = w.wnd.Hwnd().DwmSetWindowAttribute(win.DwmAttrCaptionColor(setupColorBrandDark))
		_ = w.wnd.Hwnd().DwmSetWindowAttribute(win.DwmAttrTextColor(setupColorWhite))
		_ = w.wnd.Hwnd().DwmSetWindowAttribute(win.DwmAttrBorderColor(setupColorBrandDark))
	}
}

// ADR-0125
func (t *setupTheme) registerEvents(w *setupWindow) {
	w.wnd.On().WmCtlColorStatic(func(event ui.WmCtlColor) win.HBRUSH {
		control := event.HwndControl()
		hdc := event.Hdc()
		_, _ = hdc.SetBkMode(co.BKMODE_TRANSPARENT)
		if t.highContrast {
			_, _ = hdc.SetTextColor(win.GetSysColor(co.COLOR_WINDOWTEXT))
			return t.backgroundBrush
		}
		switch control {
		case w.sidebar.Hwnd(), w.brand.Hwnd(), w.sidebarCaption.Hwnd(), w.stepOne.Hwnd(), w.stepTwo.Hwnd(), w.stepThree.Hwnd(), w.sidebarFooter.Hwnd():
			if control == w.sidebarCaption.Hwnd() || control == w.sidebarFooter.Hwnd() {
				_, _ = hdc.SetTextColor(setupColorSidebarMuted)
			} else {
				_, _ = hdc.SetTextColor(setupColorWhite)
			}
			return t.sidebarBrush
		case w.trustPanel.Hwnd(), w.trust.Hwnd():
			_, _ = hdc.SetTextColor(setupColorBrandDark)
			return t.softBrush
		case w.statusPanel.Hwnd(), w.status.Hwnd(), w.detail.Hwnd():
			if w.errorStatus && control == w.detail.Hwnd() {
				_, _ = hdc.SetTextColor(setupColorError)
			} else if control == w.detail.Hwnd() {
				_, _ = hdc.SetTextColor(setupColorMuted)
			} else {
				_, _ = hdc.SetTextColor(setupColorText)
			}
			return t.surfaceBrush
		case w.intro.Hwnd():
			_, _ = hdc.SetTextColor(setupColorMuted)
		default:
			_, _ = hdc.SetTextColor(setupColorText)
		}
		return t.backgroundBrush
	})

	w.wnd.On().WmCtlColorEdit(func(event ui.WmCtlColor) win.HBRUSH {
		color := setupColorText
		if t.highContrast {
			color = win.GetSysColor(co.COLOR_WINDOWTEXT)
		}
		_, _ = event.Hdc().SetTextColor(color)
		return t.backgroundBrush
	})

	if !t.highContrast {
		t.registerPrimaryButton(w.action)
		t.registerPrimaryButton(w.close)
	}
}

func (t *setupTheme) registerPrimaryButton(button *ui.Button) {
	button.On().NmCustomDraw(func(draw *win.NMCUSTOMDRAW) co.CDRF {
		if draw.DwDrawStage != co.CDDS_PREPAINT {
			return co.CDRF_DODEFAULT
		}
		brush := t.primaryBrush
		if draw.UItemState&co.CDIS_DISABLED != 0 {
			brush = t.disabledBrush
		} else if draw.UItemState&co.CDIS_SELECTED != 0 {
			brush = t.primaryDown
		} else if draw.UItemState&co.CDIS_HOT != 0 {
			brush = t.primaryHotBrush
		}
		_ = draw.Hdc.FillRect(&draw.Rc, brush)
		outline := t.primaryHotBrush
		if draw.UItemState&co.CDIS_DISABLED != 0 {
			outline = t.borderBrush
		}
		_ = draw.Hdc.FrameRect(&draw.Rc, outline)
		if draw.UItemState&co.CDIS_FOCUS != 0 {
			focusRect := draw.Rc
			focusRect.Left += 3
			focusRect.Top += 3
			focusRect.Right -= 3
			focusRect.Bottom -= 3
			_ = draw.Hdc.FrameRect(&focusRect, t.softBrush)
		}
		_, _ = draw.Hdc.SetBkMode(co.BKMODE_TRANSPARENT)
		_, _ = draw.Hdc.SetTextColor(setupColorWhite)
		oldFont, _ := draw.Hdc.SelectObjectFont(t.labelFont)
		text, _ := button.Hwnd().GetWindowText()
		_, _ = draw.Hdc.DrawText(text, &draw.Rc, co.DT_CENTER|co.DT_VCENTER|co.DT_SINGLELINE)
		if oldFont != 0 {
			_, _ = draw.Hdc.SelectObjectFont(oldFont)
		}
		return co.CDRF_SKIPDEFAULT
	})
}

func (t *setupTheme) updateSteps(w *setupWindow, stage Stage) {
	current := setupStepForStage(stage)
	labels := []string{setupText("setup.securityCheck"), setupText("setup.approvalAndInstallation"), setupText("setup.checkingConnection")}
	if w.options.Uninstall {
		labels = []string{setupText("setup.securityCheck"), setupText("setup.removeAgent"), setupText("setup.finish")}
	} else if w.upgrade {
		labels = []string{setupText("setup.checkingInstallation"), setupText("setup.update"), setupText("setup.checkingConnection")}
	}
	controls := []*ui.Static{w.stepOne, w.stepTwo, w.stepThree}
	for index, control := range controls {
		step := index + 1
		prefix := "○"
		font := t.sidebarFont
		if stage == StageComplete || step < current {
			prefix = "✓"
		} else if step == current {
			prefix = "●"
			font = t.sidebarBoldFont
		}
		_ = control.Hwnd().SetWindowText(prefix + "  " + labels[index])
		setControlFont(control.Hwnd(), font)
		_ = control.Hwnd().InvalidateRect(nil, true)
	}
}

func setupStepForStage(stage Stage) int {
	switch stage {
	case StageActivation, StageCommit, StageRollback, StageUninstall:
		return 2
	case StageService, StageHealth, StageComplete:
		return 3
	default:
		return 1
	}
}
