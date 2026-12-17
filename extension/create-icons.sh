#!/bin/bash

# Create simple icon using ImageMagick
# If ImageMagick is not installed: sudo apt-get install imagemagick

cd "$(dirname "$0")/icons"

# Create a simple JS icon with purple/blue gradient background
for size in 16 48 128; do
    convert -size ${size}x${size} xc:none \
        -draw "fill '#667eea' roundrectangle 0,0,${size},${size},8,8" \
        -gravity center \
        -pointsize $((size/2)) \
        -fill white \
        -font "DejaVu-Sans-Bold" \
        -annotate +0+0 "JS" \
        icon${size}.png
done

echo "Icons created successfully!"
