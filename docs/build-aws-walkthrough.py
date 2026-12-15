"""Encode a silent slide-and-real-screenshot walkthrough, explicitly not a live screen recording."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
QA = ROOT / 'observability/runtime/artifact-qa'
FFMPEG = ROOT / 'observability/runtime/media-tools/imageio_ffmpeg/binaries/ffmpeg-linux-x86_64-v7.0.2'
frames = [(QA / f'slides-aws-final/slide-{index}.png', 60) for index in range(1, 15)]
frames += [(ROOT / 'observability/runtime/aws-rehearsal-1-rerun/javafx-aws-l1.png', 30),
           (ROOT / 'observability/runtime/aws-rehearsal-2/javafx-aws-l1.png', 30)]
manifest = QA / 'aws-walkthrough.ffconcat'
lines = ['ffconcat version 1.0']
for frame, duration in frames:
    if not frame.is_file():
        raise RuntimeError('Missing verified visual')
    lines.extend(["file '" + str(frame).replace("'", "'\\''") + "'", 'duration ' + str(duration)])
lines.append("file '" + str(frames[-1][0]) + "'")
manifest.write_text('\n'.join(lines) + '\n')
output = ROOT / 'docs/delivery/huong-dan-demo-aws-15-phut.mp4'
subprocess.run([str(FFMPEG), '-hide_banner', '-loglevel', 'warning', '-n', '-f', 'concat', '-safe', '0',
    '-i', str(manifest), '-vf', 'scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2:white,format=yuv420p',
    '-r', '2', '-t', '900', '-an', '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '25',
    '-movflags', '+faststart', str(output)], check=True)
print('Silent 900-second walkthrough created from slides and two actual JavaFX cloud screenshots; not a continuous live recording.')
