"""Extract catalog-only DML; never execute legacy schema/account/order fixtures."""
import hashlib,json,re,sys
from pathlib import Path

def statements(text):
    out=[];buf=[];i=0;quote=None;line=False;block=False
    while i<len(text):
        c=text[i];n=text[i:i+2]
        if line:
            if c=='\n':line=False;buf.append('\n')
            i+=1;continue
        if block:
            if n=='*/':block=False;i+=2;buf.append(' ')
            else:i+=1
            continue
        if quote:
            buf.append(c)
            if c=='\\' and i+1<len(text):buf.append(text[i+1]);i+=2;continue
            if c==quote:
                if i+1<len(text) and text[i+1]==quote:buf.append(text[i+1]);i+=2;continue
                quote=None
            i+=1;continue
        if n=='--' and (i+2==len(text) or text[i+2].isspace()):line=True;i+=2;continue
        if c=='#':line=True;i+=1;continue
        if n=='/*':block=True;i+=2;continue
        if c in "'\"`":quote=c;buf.append(c);i+=1;continue
        if c==';':
            item=''.join(buf).strip();buf=[]
            if item:out.append(item)
        else:buf.append(c)
        i+=1
    if quote or block:raise ValueError('Unterminated SQL')
    if ''.join(buf).strip():out.append(''.join(buf).strip())
    return out

def catalog_sql(root):
    files=['db-init/schema_full.sql','db-init/catalog_patch_20260420.sql','db-init/worldcup_2026_kits_patch.sql','db-init/running_gym_patch.sql','db-init/superstar_signatures_patch.sql','db-init/product_images_seed.sql','backend/src/main/resources/db/migration/V3__migrate_product_images_to_webp.sql','backend/src/main/resources/db/migration/V4__fix_worldcup_2026_product_names.sql']
    selected=[];sources={}
    for name in files:
        data=(root/name).read_bytes();sources[name]=hashlib.sha256(data).hexdigest()
        for sql in statements(data.decode()):
            if not re.match(r'^(?:INSERT\s+INTO|UPDATE)\s+`?tbl_(?:san_pham|bien_the_san_pham)`?(?=\s|\()',sql,re.I):continue
            tables=set(re.findall(r'\btbl_[a-z_]+',sql,re.I))
            if not tables <= {'tbl_san_pham','tbl_bien_the_san_pham'}:raise ValueError('Non-catalog table referenced')
            selected.append(sql+';')
    if not selected:raise ValueError('Empty catalog')
    body='SET NAMES utf8mb4;\nSTART TRANSACTION;\n'+'\n'.join(selected)+'\nCOMMIT;\n'
    return body,{'sources':sources,'statement_count':len(selected),'sql_sha256':hashlib.sha256(body.encode()).hexdigest()}

if __name__=='__main__':
    root=Path(__file__).resolve().parents[2]
    body,manifest=catalog_sql(root)
    target=Path(sys.argv[1]);target.write_text(body);target.with_suffix('.manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'statement_count':manifest['statement_count'],'sql_sha256':manifest['sql_sha256']}))
