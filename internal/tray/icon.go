package tray

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
)

//go:embed assets/printerms.ico
var logoICO []byte

var badgeColours = map[Level]color.NRGBA{
	LevelOK:      {R: 0x16, G: 0xA3, B: 0x4A, A: 0xFF},
	LevelStandby: {R: 0x64, G: 0x74, B: 0x8B, A: 0xFF},
	LevelWarning: {R: 0xF5, G: 0x9E, B: 0x0B, A: 0xFF},
	LevelError:   {R: 0xDC, G: 0x26, B: 0x26, A: 0xFF},
}

type IconImage struct {
	Size int
	PNG  []byte
}

func StateIcons(level Level, darkTaskbar bool) ([]IconImage, error) {
	logos, err := decodeICO(logoICO)
	if err != nil {
		return nil, err
	}
	icons := make([]IconImage, 0, len(logos))
	for _, logo := range logos {
		canvas := toNRGBA(logo)
		if darkTaskbar {
			lightenStrokes(canvas)
		}
		if level == LevelNeutral {
			desaturate(canvas)
		} else {
			drawBadge(canvas, badgeColours[level])
		}
		var encoded bytes.Buffer
		if err := png.Encode(&encoded, canvas); err != nil {
			return nil, err
		}
		icons = append(icons, IconImage{Size: canvas.Bounds().Dx(), PNG: encoded.Bytes()})
	}
	return icons, nil
}

func BestIcon(icons []IconImage, size int) IconImage {
	best := IconImage{}
	for _, icon := range icons {
		switch {
		case best.Size == 0:
			best = icon
		case icon.Size >= size && (best.Size < size || icon.Size < best.Size):
			best = icon
		case best.Size < size && icon.Size > best.Size:
			best = icon
		}
	}
	return best
}

func decodeICO(raw []byte) ([]image.Image, error) {
	if len(raw) < 6 || binary.LittleEndian.Uint16(raw[0:]) != 0 || binary.LittleEndian.Uint16(raw[2:]) != 1 {
		return nil, errors.New("logo is not an icon file")
	}
	count := int(binary.LittleEndian.Uint16(raw[4:]))
	if count == 0 || len(raw) < 6+16*count {
		return nil, errors.New("logo icon directory is truncated")
	}
	images := make([]image.Image, 0, count)
	for index := 0; index < count; index++ {
		entry := raw[6+16*index:]
		size := int(binary.LittleEndian.Uint32(entry[8:]))
		offset := int(binary.LittleEndian.Uint32(entry[12:]))
		if offset < 0 || size <= 0 || offset+size > len(raw) {
			return nil, fmt.Errorf("logo icon entry %d is out of range", index)
		}
		decoded, err := png.Decode(bytes.NewReader(raw[offset : offset+size]))
		if err != nil {
			return nil, fmt.Errorf("logo icon entry %d is not a PNG: %w", index, err)
		}
		images = append(images, decoded)
	}
	return images, nil
}

func toNRGBA(source image.Image) *image.NRGBA {
	bounds := source.Bounds()
	canvas := image.NewNRGBA(image.Rect(0, 0, bounds.Dx(), bounds.Dy()))
	for y := 0; y < bounds.Dy(); y++ {
		for x := 0; x < bounds.Dx(); x++ {
			canvas.Set(x, y, source.At(bounds.Min.X+x, bounds.Min.Y+y))
		}
	}
	return canvas
}

func desaturate(canvas *image.NRGBA) {
	for offset := 0; offset+3 < len(canvas.Pix); offset += 4 {
		pixel := canvas.Pix[offset : offset+4]
		grey := uint8((299*uint32(pixel[0]) + 587*uint32(pixel[1]) + 114*uint32(pixel[2])) / 1000)
		pixel[0], pixel[1], pixel[2] = grey, grey, grey
	}
}

func lightenStrokes(canvas *image.NRGBA) {
	for offset := 0; offset+3 < len(canvas.Pix); offset += 4 {
		pixel := canvas.Pix[offset : offset+4]
		if 299*uint32(pixel[0])+587*uint32(pixel[1])+114*uint32(pixel[2]) < 80*1000 {
			pixel[0], pixel[1], pixel[2] = 0xFF, 0xFF, 0xFF
		}
	}
}

func drawBadge(canvas *image.NRGBA, fill color.NRGBA) {
	size := float64(canvas.Bounds().Dx())
	diameter := math.Round(size * 9 / 16)
	ring := math.Max(1, math.Round(size/16))
	radius := diameter / 2
	centre := size - radius
	white := color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	for y := 0; y < canvas.Bounds().Dy(); y++ {
		for x := 0; x < canvas.Bounds().Dx(); x++ {
			distance := math.Hypot(float64(x)+0.5-centre, float64(y)+0.5-centre)
			if outer := coverage(radius - distance); outer > 0 {
				blend(canvas, x, y, white, outer)
			}
			if inner := coverage(radius - ring - distance); inner > 0 {
				blend(canvas, x, y, fill, inner)
			}
		}
	}
}

func coverage(inside float64) float64 {
	return math.Max(0, math.Min(1, inside+0.5))
}

func blend(canvas *image.NRGBA, x, y int, colour color.NRGBA, opacity float64) {
	offset := canvas.PixOffset(x, y)
	pixel := canvas.Pix[offset : offset+4]
	sourceAlpha := opacity * float64(colour.A) / 255
	destinationAlpha := float64(pixel[3]) / 255
	alpha := sourceAlpha + destinationAlpha*(1-sourceAlpha)
	if alpha == 0 {
		return
	}
	channels := [3]uint8{colour.R, colour.G, colour.B}
	for index, channel := range channels {
		value := (float64(channel)*sourceAlpha + float64(pixel[index])*destinationAlpha*(1-sourceAlpha)) / alpha
		pixel[index] = uint8(math.Round(value))
	}
	pixel[3] = uint8(math.Round(alpha * 255))
}
