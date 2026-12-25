"""Convert private synthetic Xvfb XWD screenshots to lossless PNG without additional dependencies."""
import pathlib
import struct
import sys
import zlib

def png_chunk(tag, data):
    return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data)&0xffffffff)

def convert(src,dest):
    raw=src.read_bytes()
    assert len(raw)>=100
    h=struct.unpack(">25I",raw[:100])
    size,version,fmt,depth,w,height,xoffset,order,unit,bitorder,pad,bpp,stride,visual,r,g,b,bits,entries,ncolors,ww,wh,wx,wy,border=h
    assert version==7 and fmt==2 and depth in (24,32) and bpp==32 and order in (0,1)
    assert xoffset==0 and 0<w<=800 and 0<height<=600 and stride>=w*4
    assert size>=100 and ncolors<=256 and visual in (4,5)
    assert (r,g,b)==(0xff0000,0xff00,0xff)
    start=size+12*ncolors
    assert start+height*stride==len(raw)
    rows=[]
    for y in range(height):
        line=raw[start+y*stride:start+y*stride+w*4]
        rgb=bytearray()
        for v, in struct.iter_unpack("<I" if order==0 else ">I",line):
            rgb.extend(((v>>16)&255,(v>>8)&255,v&255))
        rows.append(b"\0"+rgb)
    dest.write_bytes(b"\x89PNG\r\n\x1a\n"+png_chunk(b"IHDR",struct.pack(">IIBBBBB",w,height,8,2,0,0,0))+png_chunk(b"IDAT",zlib.compress(b"".join(rows),9))+png_chunk(b"IEND",b""))
    print(src.name,w,height)

if __name__=="__main__":
    path=pathlib.Path(sys.argv[1])
    for src in sorted(path.glob("*.xwd")):
        convert(src,src.with_suffix(".png"))
