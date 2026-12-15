from pathlib import PurePosixPath
import tarfile
def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def extract_public_archive(archive, output, *, maximum_bytes=536870912, maximum_entries=10000):
    require(type(maximum_entries) is int and 0 < maximum_entries <= 40000, "invalid archive entry bound")
    require(not output.exists() and not output.is_symlink(), 'fresh collection directory required')
    require(type(maximum_bytes) is int and 0 < maximum_bytes <= 536870912, 'invalid archive bound')
    seen, members, total = set(), [], 0
    created_paths=set()
    with tarfile.open(name=None if hasattr(archive,'read') else archive, fileobj=archive if hasattr(archive,'read') else None, mode='r:') as stream:
        for index, member in enumerate(stream):
            require(index < maximum_entries, 'archive entry count exceeded')
            require((member.isfile() or member.isdir()) and member.sparse is None, 'archive links/special entries rejected')
            name = member.name
            while name.startswith('./'):
                name = name[2:]
            if name in ('', '.') and member.isdir():
                continue
            path = PurePosixPath(name)
            require(name and not path.is_absolute() and '..' not in path.parts and path.as_posix() == name
                    and not any(c in name for c in '\\:\0\r\n'), 'unsafe archive path')
            require(name not in seen, 'duplicate archive path')
            seen.add(name)
            require(member.size >= 0 and (not member.isdir() or member.size == 0), 'invalid archive size')
            total += member.size
            require(total <= maximum_bytes, 'archive size bound exceeded')
            # Account implicit parent directories BEFORE creating the output tree.
            for prefix in (path,*path.parents):
                if str(prefix)!='.':created_paths.add(prefix.as_posix())
                require(len(created_paths)<=maximum_entries, 'archive file/directory metadata bound')
            members.append((member, path))
        output.mkdir()
        root = output.resolve()
        for member, relative in members:
            destination = root.joinpath(*relative.parts)
            require(destination.resolve().is_relative_to(root), 'archive escaped collection root')
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            source = stream.extractfile(member)
            require(source is not None, 'missing archive content')
            with source, destination.open('xb') as target:
                remaining = member.size
                while remaining:
                    chunk = source.read(min(65536, remaining))
                    require(chunk, 'truncated archive content')
                    target.write(chunk)
                    remaining -= len(chunk)
