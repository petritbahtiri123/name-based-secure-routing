"""Explicit second through twentyninth attempts only. No discovery, auto-increment or reuse of attempt one."""
from hashlib import sha256
from pathlib import Path
import stat

PARENT="d662535f40ee386886e8a32bd369a743805962635717f21b94b736f3b234e438"
INDEX="af2052205ce72d59a59dfe919875d1170f17ef46bc040c90468c5fb798eafab9"
OLD_KEY="0cccde57eb79c292c14cb2de9c9df80d6b90818d157b3d2e2432ca960a6cc68d"


def checked(path,digest):
    if path.resolve(strict=True)!=path:
        raise ValueError("aliased prior evidence")
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not 0<st.st_size<=262144:
        raise ValueError("prior evidence extent")
    raw=path.read_bytes()
    if sha256(raw).hexdigest()!=digest:
        raise ValueError("changed prior evidence")
    return raw


def second_path(first,*,xdc=False):
    first=Path(first)
    if first.resolve(strict=True)!=first:
        raise ValueError("aliased attempt")
    if xdc:
        checked(first/"attempt.json",PARENT)
    else:
        rows=checked(first/"evidence.sha256",INDEX).decode("ascii").splitlines()
        files={name:digest for digest,name in (r.split("  ",1) for r in rows)}
        if len(files)!=17 or files.get("xdc/attempt.json")!=PARENT:
            raise ValueError("wrong attempt lineage")
        for name,digest in files.items():
            checked(first/name,digest)
    return first.with_name(first.name+"-02")


SECOND="bfb2c1041c2058a7812a6c64e67f92959d63502405642ee8feaa58790526e1bd"
THIRD="47b8cce95c1f0ae80852c767d2c17873af57cb8cdc7a18253ae143bebae57806"
FOURTH="b01db3344dac41d3bd96a02d6698686d04d250f5c812130b4a3315ff25dd0181"
FIFTH="4c8a2ad14c067e9e5a876e108855e51c26a0cf81d5346967ddd9c217fa2d720c"
SIXTH="16301ec815e210dbc3976cb85930151025b6a28642b33a9b6b3450d3dad61810"
SEVENTH="4e7edd1627f92034894e8e2beb805fac2e58a98c055a4b95fb11ec0a3ec6d698"
EIGHTH="119b84cea27fa727b56b81e902b1c0497d2df9cc4f0beb193684740653418f11"
NINTH="746a869519281ee1f586906b19526d2f95ad84b4a68f8ec497f5660e76e92bc7"
TENTH="cb5c1560a3df0b7fb35dd876108dcd7ea15ff090ec70f404320b648be38230e8"
ELEVENTH="d08170d340b457b24a5aa1eeca29f885f50d6859d409f35e5165a3d3186295fc"
TWELFTH="2b7e3b6cc334bb06e8f72f85de4ea7588ea03d53f9bd792cf664070d1b1d4d7b"
THIRTEENTH="7cbc538e6bf0f098c81ff3c63ad2f12b6a462bcee261d4ceec466876060df498"
FOURTEENTH="320c1d4378706fe369ddc0ea178d6aa166726eda3d7810f0f4b6f6257fd4ba2e"
FIFTEENTH="95191ca07ecaa2d64d55c53d08f28766322a131d5605193c589e8d1d237b320e"
SIXTEENTH="a44d2f0ea5da2266460e385d10a501843644d34754761cc4e5ef5c6998860113"
SEVENTEENTH="e9109ac01d8016517e485d2106a57fb400106c01d1099d9e8c6eb6f365b4a1ee"
EIGHTEENTH="6c906e63de877af839a87344634e363f1089dc98a345a6632d422ba0ac6ecffe"
NINETEENTH="96e4e6c4303a258792dc902cc356233b8d3d2c885e9e05193e522a7ab8306ad4"
TWENTIETH="a1e85bedbda38df8de633ecc870770b554eaa8a8054f115da5664b825837cfa2"
TWENTYFIRST="dda68b2054e3749b1fcdb6286582ec90c0b2a2c3c63e47688d1a0fb1d6cd59af"
TWENTYSECOND="3103d2cb0ef1d880461c7cc6bad40ead90a7fbf8f1dc6d6ecac59f5a4553fc43"
TWENTYTHIRD="439f2ab3ec2e1c1922075cb0318048af99fec821882397d9a3b5c961d045ee28"
TWENTYFOURTH="2491d722b3ba6e3b65eeb2d8b3b1073a2ed21c001d2b648571f3deba70554b09"
TWENTYFIFTH="924ca209fb6e108a1f82377c18f52e7840f48407def318c03ab25f64f464b6fb"
TWENTYSIXTH="ba3ca7cc54b9d36d90e47536fd9d2cb24008c92b6226975648c736270cdf2d03"
TWENTYSEVENTH="229f9cbbe5371ff402470329b31a632b2d71dfe409174942d919ceffc31c51b5"
TWENTYEIGHTH="638e32565ddd6050cc4dd7b21092d61e2a72de0de2c43f9acdb76047e4a2b856"
TWENTYEIGHTH_KEY="bfd74dd23ce184c3ba0362c1ca2cb9cce45bcaf68b372425827d4270bde6969f"
TWENTYSEVENTH_KEY="d2ea2c95592d3e9917dab03fb371df4e5c6c437dfa85bda75667af26a4cb750d"
TWENTYSIXTH_KEY="4690d44131bf40d6d62a13312290589800fcef9bf98abeed89ac549a838a8bbf"
TWENTYFIFTH_KEY="cbb364c56dce17138737d4154f2c6339de233257bae42f7514c9449dfe0c5285"
TWENTYFOURTH_KEY="03c94fa2d2b89878d84f4020e09b01bac903b320b757377d63ae40f2191dfb34"
TWENTYTHIRD_KEY="654fa4108be7fdeab8af8aa771604e6c9aa8e8b8b829a88e9f9c47cff1e7a0c6"
TWENTYSECOND_KEY="6926af48f198f3b7ebb7c487442a1d471657dd5f7274f77254904c776af26ea4"
TWENTYFIRST_KEY="13a182831fa45f5f55a9e2a4a6069ecf193065a02a46a824e2c15b8b72b93730"
TWENTIETH_KEY="6f6de6a0055ed432d6ae8aa76815f224a94c0e7290f94ad9227f01ecaf50105e"
NINETEENTH_KEY="96dfc4b26f908175b3b72cf1ab93cd8a5fe8c74321d09da4dff33373bf77d2bc"
EIGHTEENTH_KEY="f70a9a1f68a4d71f8f4bb21b5d113f2a698d0cfc3e58cf8c26658e12f18648e3"
SEVENTEENTH_KEY="877f1ed61b69c2f9fd5b2de4e82d6b69d72392dd57a4cad3fb3598d4188b1e22"
SIXTEENTH_KEY="15764efd722bc3909fafa0d82df09a4037ebea396352ad000594d351d653af7f"
FIFTEENTH_KEY="6600b89cb67a257c59aae17c43ec72feb23fd0ea65bec9cc51ffa2fb137e6480"
FOURTEENTH_KEY="d406879bb239a3cd1e32d9dd6ed60084657f8a4553687dfbb4fdd88d8f306ae9"
THIRTEENTH_KEY="c13eaa821d09ba0ef660615ef0b0ebc2edbfc244bdfb08cd89480147c83ee3b8"
TWELFTH_KEY="628ee9f6ac73120eb3ffc33841fe34fedb65634f70bef060a887093ca7cec6da"
ELEVENTH_KEY="f9b9c5675752d7480bccf794d454c3735f3ce13662440ca2d23a79255594119d"
TENTH_KEY="a081348c6fe59035a1ae2bb115609a138fe4c22d6036306a2c9d9c1e2e080d89"
NINTH_KEY="e3023ab2402ab2d5010b8a6cee893e22bb6109aa29123206c19b43e8df9cc4e1"
EIGHTH_KEY="81a38fcc400be20cd035fb6d49a85b4d74e7eb6c373ca609af7d1e9ec77fd958"
SEVENTH_KEY="0e7e5285eb32831e5a8bcbdd4d9bf74977b41c4035af557b8db5deca365ade09"
SIXTH_KEY="493c5496c6258f595362f0c1c03133ad630d2126c0a3f6c85119fccbcf46941d"
FIFTH_KEY="7b4a91609b229dc3f3ab69d9fb9e08b57fed9585e846ea3221489c450617ddd3"
FOURTH_KEY="9b6dceefdfd15b4a28ce51b7c59fbf2185b6b5131bba93fc8d7405a311f7bca9"
THIRD_KEY="40ecdba4085d90d3c2f066776fba8b42434c06ffc813d6b84c209d0348ceb514"
SECOND_KEY="995aed8efe456234f05ce2b22ed7268400fd06b4d8640b4968ecaf31b33165ee"


def retry_path(first,previous,*,xdc=False):
    if previous==TWENTYEIGHTH:
        ready=retry_path(first,TWENTYSEVENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentyeighth attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYEIGHTH)
            state=ready/"state"
            claims={"traffic-release.claim":"31e54bd9f62802540f823511d4ae9d0b0a063b961ead89e0ff551f007386add0",
                    "load-entry.claim":"3abc0b098c79ab782c063cfdc33a5e38cd572bb5b440579ea8653d773b1ab786",
                    "readback.claim":"c2c8a62c3f22f6ec798ff2b9751f71ad0ae350c0b162c49a7609311e0a09e031"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentyeighth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","dce5f1071884a1744a2041590c382ab4fcd30500d83967213fdad2f66453f918")
        else:
            index=checked(ready/"evidence.sha256","2244ba29f626967e4e6737acc4716de7720ad71ec65b0c6107032170b0e3bec5")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYEIGHTH:
                raise ValueError("wrong twentyeighth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-29")
    if previous==TWENTYSEVENTH:
        ready=retry_path(first,TWENTYSIXTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentyseventh attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYSEVENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"79a7630ce6f015a5b45830025476eaed1b548faffc00f2103260546241d5bf76",
                    "load-entry.claim":"04702a5f2a9682319d98730d50b8f74e1a1ac4c6bf8f0dd2fdc6de64bb6cac06",
                    "readback.claim":"861e348a580c483637742ddb8d691c4e35d38e0dfaec73b50c6d7162b99ae02f"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentyseventh attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","1caa34275f2b50201020aad72d37133c35ff4e300f3f321404e2f2a57ba2d9e7")
        else:
            index=checked(ready/"evidence.sha256","907b7cffb3ec1db26fe943c7332dfe5c30c4e8eb36af021e73abc3c3d64f3011")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYSEVENTH:
                raise ValueError("wrong twentyseventh attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-28")
    if previous==TWENTYSIXTH:
        ready=retry_path(first,TWENTYFIFTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentysixth attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYSIXTH)
            state=ready/"state"
            claims={"traffic-release.claim":"a6e4d0b273a1c13617cd5157d2d0ddeed949de35d2572b28f9687796d4a3fb14",
                    "load-entry.claim":"d78760709f69786808f4105193f12019ebee35f3bace0198fb1a9394defe1bfe",
                    "readback.claim":"bd30d7f0deb3b44f86c9abac29b92add1093ba1330114586c102bc26f203f2b7"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentysixth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","1ff16a2b7a468b515e6083ffb1d99a28ec0c2795aece529cc22bb9df8a88e407")
        else:
            index=checked(ready/"evidence.sha256","da9fae89358ddf578253645090e80012f53444a8c1a8acc105b88e63607b4681")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYSIXTH:
                raise ValueError("wrong twentysixth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-27")
    if previous==TWENTYFIFTH:
        ready=retry_path(first,TWENTYFOURTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentyfifth attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYFIFTH)
            state=ready/"state"
            claims={"traffic-release.claim":"8bfc56c6645e50193539fda259fa5174060e6caa0283e4af5fa10088db0dc0dd",
                    "load-entry.claim":"570b00b75a6163afb028c531feba9290d59c0db88443a3dba49dc18ebd0faca0",
                    "readback.claim":"64565d9dfacf1525fc2b305404b1f54c5659ae1960cfe0a5e8ba33f576a6fef8"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentyfifth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","dc266f4c53dacaa6ed73a09da4f0c2a95a626e470863f4aac29c06d549d1301d")
        else:
            index=checked(ready/"evidence.sha256","fba556bd7acd7991ee8493efeb59e5ef10d1415b1f530bc603e033486cf12eb0")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYFIFTH:
                raise ValueError("wrong twentyfifth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-26")
    if previous==TWENTYFOURTH:
        ready=retry_path(first,TWENTYTHIRD,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentyfourth attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYFOURTH)
            state=ready/"state"
            claims={"traffic-release.claim":"e38e77c0c5d20c817d71ae8363b626967d222c1592c19141194b4d9698bf82cd",
                    "load-entry.claim":"53e7534b71a6ef3e60c2d1a45c3188a9652a1c016157a0521db9f728ff7a96bc",
                    "readback.claim":"b58b6ff2b18864f562475977e3373d72b3b1931b5297d0686f0880f0ed6e5b3e"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentyfourth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","6bad06c96584f208eaa77666b47c158b376bd285cf6e789e3ba02139317bcdfc")
        else:
            index=checked(ready/"evidence.sha256","f5fb71546382398337662f0a46ebf9e33a5217303fa3a830d9764903ed2a14ce")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYFOURTH:
                raise ValueError("wrong twentyfourth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-25")
    if previous==TWENTYTHIRD:
        ready=retry_path(first,TWENTYSECOND,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentythird attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYTHIRD)
            state=ready/"state"
            claims={"traffic-release.claim":"6a19b7d88486d055e7ea15c0cecc29fda1f8d32ad4c19100182492f3a2c8ef80",
                    "load-entry.claim":"bfc3b1cf51cc3b2daf825231550dcaeea7f50af45c274d83aee6343823d59bee",
                    "readback.claim":"b47ae17b39973d97157adbf9b461422de85fb0d43cbb33bc43a42c1b5c7bcfbb"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentythird attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","15053ec5b5dbc9ab07c8041680baca4c632b66b73eded84f63b0efc5fa10c160")
        else:
            index=checked(ready/"evidence.sha256","1381856938c754aaf43f5a1a7abb410d8774a02cf59ca005ed4a5874d949d4cc")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYTHIRD:
                raise ValueError("wrong twentythird attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-24")
    if previous==TWENTYSECOND:
        ready=retry_path(first,TWENTYFIRST,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentysecond attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYSECOND)
            state=ready/"state"
            claims={"traffic-release.claim":"b9b6b7970685275dbfc500eb40913eefbce4c367e9e6e445b131257ecd1c9ac6",
                    "load-entry.claim":"e3892cc01f80a4b7f24b048123a00f93818d1e1a01200ac1fd406de499852e5f",
                    "readback.claim":"774088faafa8232e95586db07ebd721b16bbc944f70073c4e9ea8c011d198cb5"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentysecond attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","9d6a35265fca85ca3823d66a01fa109371b3170be03631eae7af43e4a39bb3c6")
        else:
            index=checked(ready/"evidence.sha256","53e4f38b982b352ba34da6ea21ddc83d83e28810bff57a046dea75ea4c3be7f3")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYSECOND:
                raise ValueError("wrong twentysecond attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-23")
    if previous==TWENTYFIRST:
        ready=retry_path(first,TWENTIETH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentyfirst attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTYFIRST)
            state=ready/"state"
            claims={"traffic-release.claim":"9c14ba77e5746fbb63da9ba61c1735309d13727d01ecb6978dde1b48f56bead3",
                    "load-entry.claim":"d50039ec7c2c1556da0ab91d36322128966fb7ebfa78e63aac99fbc9a0f967ff",
                    "readback.claim":"9b56acb1b05b7c4ea532abffb4659cda904da6b3d14e4dbd4048d0807c96dc8b"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentyfirst attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","4495127c2e9e73e463b064e0dbce3a72170847e8d19a106cdd41495205c34992")
        else:
            index=checked(ready/"evidence.sha256","d6954b9016f88e39d78004d2809af88d5b10a62df3a653efdd3c7d579f741f34")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTYFIRST:
                raise ValueError("wrong twentyfirst attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-22")
    if previous==TWENTIETH:
        ready=retry_path(first,NINETEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twentieth attempt")
        if xdc:
            checked(ready/"attempt.json",TWENTIETH)
            state=ready/"state"
            claims={"traffic-release.claim":"51f45d7ab5242772e743951201ac72525bb960ded530980e847df2472a62c6cc",
                    "load-entry.claim":"6b069f6302d538fdef080cbab10ad15caa541da432182449af9dd29c4868c016",
                    "readback.claim":"bfd68487e5f43c3ab51ec97ddef1420bd4b5f0eab1c66c5bcd6ad4a6f555f01e"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twentieth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","ed477ef3d5e58e8e9678bea6e114a0400a1ee6a004551d579b65ada728e67edb")
        else:
            index=checked(ready/"evidence.sha256","472695b41778a7a781a13a68760996627e2257270aca92635f3403923fdcd4f8")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=TWENTIETH:
                raise ValueError("wrong twentieth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-21")
    if previous==NINETEENTH:
        ready=retry_path(first,EIGHTEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased nineteenth attempt")
        if xdc:
            checked(ready/"attempt.json",NINETEENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"2d1357468176cd8575525d3d0fc7794ab0088e8e1f4d0465160196c7a5cee63a",
                    "load-entry.claim":"281221a29401b46cf0801dee2d73d4039a0c523ba1fdd32e560c336a4e8cf1f2",
                    "readback.claim":"ae9559fabe0c1725585eeabd01c0cad0ed8402988c9ce33fbfed6162fec99492"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong nineteenth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","95adeaba8f5adc4486414705d91c475c7202a059c11c5c87c30ded3c5e84d924")
        else:
            index=checked(ready/"evidence.sha256","1a6392ba2d080605924dd67d113b9ccd4e828bb17bf4160c72f2103b0ce37779")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=31 or files.get("xdc/attempt.json")!=NINETEENTH:
                raise ValueError("wrong nineteenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-20")
    if previous==EIGHTEENTH:
        ready=retry_path(first,SEVENTEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased eighteenth attempt")
        if xdc:
            checked(ready/"attempt.json",EIGHTEENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"2ef278ecb6517c23b934d22bdf0a85da4ae55a8b08dd44fc1b1f31025e543c6b",
                    "load-entry.claim":"a38047f6bc32f6a12bb511a47650e8ae175be63bd029a7430cea948570ae488b",
                    "readback.claim":"d1ad716d91200a9c4c6a59c87300eed0385519aa79e2336adbca93ae97ae2bf4"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong eighteenth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","83ee8156f93bf025fbb67d9672e8c9ca4772cb74810b9e0cc8cc4a41ea7afaea")
        else:
            index=checked(ready/"evidence.sha256","ddf0c1e594da7f03aeaad979cc983b2f7c1899b063293c2f8bdd20bfa9a836fd")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=27 or files.get("xdc/attempt.json")!=EIGHTEENTH:
                raise ValueError("wrong eighteenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-19")
    if previous==SEVENTEENTH:
        ready=retry_path(first,SIXTEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased seventeenth attempt")
        if xdc:
            checked(ready/"attempt.json",SEVENTEENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"e2484f9e88fec1345143a2ac011fad4834a2122aebab3c081ddc75dce8f29723",
                    "load-entry.claim":"02b7c326e6924541f5426f7fc4c6a0b1efdf2f35c39336a5419b824cad903108",
                    "readback.claim":"66a89eb276ba5233379ce527692e4047a2122fa2fa822b13e29a225d667c9f4d"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong seventeenth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","42bfb38b609c483f8afb45b74d3114e48946d4cd2ed88a404b633455a839453e")
        else:
            index=checked(ready/"evidence.sha256","9fdf5123fb99a7aa92100f3892d2760a93606f1297f0979c91a3880cae937cf5")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=SEVENTEENTH:
                raise ValueError("wrong seventeenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-18")
    if previous==SIXTEENTH:
        ready=retry_path(first,FIFTEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased sixteenth attempt")
        if xdc:
            checked(ready/"attempt.json",SIXTEENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"b86a59c6afe24a2d0af8035ceb180c31680f2b205e9ba4ab07324bd258e96d80",
                    "load-entry.claim":"94a4321b8b3c27fc5dbcc72182b7a37ba40aa4b9c9ee47108cbfea47b0fa698c",
                    "readback.claim":"2b1dfdba66dac460119dde75ba00de7db05a87f7018b7586ac0802d8234718c2"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong sixteenth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
            checked(ready/"pair.json","99da1682e5a9f51b5ba0e5e83dd7a0d8465f17d4201c9835862b3303a6c6495a")
        else:
            index=checked(ready/"evidence.sha256","6928f96d9c691d8a409bb453787306a1a2e85182a3c59553c4914c96941a9970")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=19 or files.get("xdc/attempt.json")!=SIXTEENTH:
                raise ValueError("wrong sixteenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        stopped_inventory(first,xdc,"-17","d1fc4c50c90561c0d31a32747ef4f7d09d69f5fd823092dd862de03e7f425612",
                          "cc51cf85723fb131610ca82785da5b321037d65c596a86df8738fea377572eed")
        return first.with_name(first.name+"-17b")
    if previous==FIFTEENTH:
        ready=retry_path(first,FOURTEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased fifteenth attempt")
        if xdc:
            checked(ready/"attempt.json",FIFTEENTH)
            state=ready/"state"
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!={"load-entry.claim"}:
                raise ValueError("wrong fifteenth attempt claims")
            checked(state/"load-entry.claim","60ceb87ec16fd5cec000ccb5ac556864c378193786a75e16db2d0d26570d23d8")
            checked(ready/"pair.json","f01783a078b1af66c7766fe69a445e391026db060a3b3b6159c1b1863d4e1de9")
        else:
            index=checked(ready/"evidence.sha256","d20b4663d750496fcf4f23b967272de41568f95b50aafad8939002e3573e692e")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=18 or files.get("xdc/attempt.json")!=FIFTEENTH:
                raise ValueError("wrong fifteenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-16")
    if previous==FOURTEENTH:
        ready=retry_path(first,THIRTEENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased fourteenth attempt")
        if xdc:
            checked(ready/"attempt.json",FOURTEENTH)
            state=ready/"state"
            if (state.resolve(strict=True)!=state or any(state.iterdir()) or
                    {p.name for p in ready.iterdir()}!={"state","attempt.json","inventory.json","baseline.json"}):
                raise ValueError("fourteenth attempt crossed host preparation")
            checked(ready/"inventory.json","ef4da5b81a41d4f031eb55748f470d8c11d8c584061dac8dce5352f63eb80c8e")
            checked(ready/"baseline.json","2949f92260d2766a0425a4f93b4869e4252fe3e9a895df07120ee8356dc625a8")
        else:
            index=checked(ready/"evidence.sha256","0a71b8b288f8c091ac6d8f3c19c5671812074bc990d7c19b3b4f0facf83c16ac")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=10 or files.get("xdc/attempt.json")!=FOURTEENTH:
                raise ValueError("wrong fourteenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-15")
    if previous==THIRTEENTH:
        ready=retry_path(first,TWELFTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased thirteenth attempt")
        if xdc:
            checked(ready/"attempt.json",THIRTEENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"980da22896580d0c08738c9ee738b001b87c6a8b37c01893a4ef78b190f81eef",
                    "load-entry.claim":"6ab2e04899fd9fa75f204ef25c63cc73d4b5333468bd951535d4120ebc843299",
                    "readback.claim":"f8038671cf78f451b61ef819b56390e53977ebd2a8891cda00c05f52b1fc6913"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong thirteenth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","c08f049f437efb1db4c8766bb06c1ff4628b417d90aeddabe9f45f67baeaf204")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=19 or files.get("xdc/attempt.json")!=THIRTEENTH:
                raise ValueError("wrong thirteenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-14")
    if previous==TWELFTH:
        ready=retry_path(first,ELEVENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased twelfth attempt")
        if xdc:
            checked(ready/"attempt.json",TWELFTH)
            state=ready/"state"
            claims={"traffic-release.claim":"01fc59255701c698d48a30a3bc222f6d27252c4ab100581b792ee975cbab58e3",
                    "load-entry.claim":"f208cc29395e97f12d59a5c43d2e112616a9cb6d29a1b4643b90088dc5bfddc9",
                    "readback.claim":"8863da8604d838e8b28225642050e34e11c89d38fc42225760f2ec684544da11"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong twelfth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","540bf04bc58207adb9374cf203ab2cbf62e010bd9322fd9eef2a91b02f0c7dab")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=19 or files.get("xdc/attempt.json")!=TWELFTH:
                raise ValueError("wrong twelfth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-13")
    if previous==ELEVENTH:
        ready=retry_path(first,TENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased eleventh attempt")
        if xdc:
            checked(ready/"attempt.json",ELEVENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"3e4aee99cf3ac1557287a2e7ffb62c6052908955d7c518ee15d4630a0eb89026",
                    "load-entry.claim":"1e3ff90b0100054bb0ec8a572d0761e3c3d2941bfecd2b56ab3f0aa89d7aecff",
                    "readback.claim":"196a25ec7d7b8ce49a940b1a1c4e20ed9dc07663147e9bd96047d9eeba235056"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong eleventh attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","aa2616e4c05cfaa826df9932e273030b6a7edc656eaa3e14dba130c37fa8bc1d")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=ELEVENTH:
                raise ValueError("wrong eleventh attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-12")
    if previous==TENTH:
        ready=retry_path(first,NINTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased tenth attempt")
        if xdc:
            checked(ready/"attempt.json",TENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"03c5d77621be14a11d134b3296c180e423e42c2e32de494f4f08862a9845c708",
                    "load-entry.claim":"34e960e53db79e2ababe50582fc1dc192ee59689c99fa58ee58f45f18a7b9427",
                    "readback.claim":"ba15f962ef937b090f173ebf69d2e1f3bc03664d26fd71163285c11ec37f5b5e"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong tenth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","4eddf44f733fc1113e778fc9b282948afdfa3cba02b84f27f3ad65c8e7c14c47")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=TENTH:
                raise ValueError("wrong tenth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-11")
    if previous==NINTH:
        ready=retry_path(first,EIGHTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased ninth attempt")
        if xdc:
            checked(ready/"attempt.json",NINTH)
            state=ready/"state"
            claims={"traffic-release.claim":"6a03a1eb8f78d077a48194a7f6082cf1ae5f4d49df28e7e43224519b590c17fc",
                    "load-entry.claim":"3b200cb5721a06b17b16b0fa41dc6bc6a9a8f5b8d1ca72a81f2ab96e43b0b12e",
                    "readback.claim":"d0f0eaa8dcb74be5cedcc13d4d5caef941c591b6be269781c2749387996d5740"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong ninth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","01d4aba5aebc9474fe4c01cc85a5ff943052ebc5cebb485200ed13546f4a7e5c")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=NINTH:
                raise ValueError("wrong ninth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-10")
    if previous==EIGHTH:
        ready=retry_path(first,SEVENTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased eighth attempt")
        if xdc:
            checked(ready/"attempt.json",EIGHTH)
            state=ready/"state"
            if state.resolve(strict=True)!=state or any(state.iterdir()):
                raise ValueError("unexpected eighth attempt claims")
        else:
            index=checked(ready/"evidence.sha256","0dd3b3be03dfa9e4fc0a2864b2ef8e91b45c796b0a2f64d69e9a1f1c3c610f3f")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=7 or files.get("xdc/attempt.json")!=EIGHTH:
                raise ValueError("wrong eighth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-09")
    if previous==SEVENTH:
        ready=retry_path(first,SIXTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased seventh attempt")
        if xdc:
            checked(ready/"attempt.json",SEVENTH)
            state=ready/"state"
            claims={"traffic-release.claim":"296e7679f47b47ad1f9088c9a2871cb16d9b57a00a1437d23e65170f7f6d80ea",
                    "load-entry.claim":"be871e20dd928419c65563d84e92ba310fb7d6094d9d283dc875012d7c30afce",
                    "readback.claim":"d6169e74b7cc0e9abf06cdf8e1d852ee12df1aed1042b37cc5e5a05cf33220c3"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong seventh attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","83827b3589df61a1ecc882ade94f5572e1ad3f506db4795e18fa0385bc20cebb")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=SEVENTH:
                raise ValueError("wrong seventh attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        # The initial SSH banner timed out before any controller bytes arrived.
        failed=first.with_name(first.name+"-08")
        if xdc:
            try:
                failed.lstat()
            except FileNotFoundError:
                pass
            else:
                raise ValueError("unexpected XDC reservation")
        else:
            if failed.resolve(strict=True)!=failed or {p.name for p in failed.iterdir()}!={"archive.sha256","transport.stderr"}:
                raise ValueError("unexpected local reservation state")
            checked(failed/"transport.stderr","5cb0c1231d33323ce235f9f008691e9d3289a9f68bba908efbb9e27d3d565890")
            checked(failed/"archive.sha256","7402834b307690735f51a93b5de51dbeb9f3d84888957aa69fe29bb130bed8bd")
        return first.with_name(first.name+"-08b")
    if previous==SIXTH:
        ready=retry_path(first,FIFTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased sixth attempt")
        if xdc:
            checked(ready/"attempt.json",SIXTH)
            state=ready/"state"
            claims={"traffic-release.claim":"637f01e94823b88b2baed9a097189bed2e590548244e958972a3bb0e0a5ede25",
                    "load-entry.claim":"780d6ace201d7bea6bae64c22b55fb3d0e0b0cd3009eed39537a661b4b3ce4c1",
                    "readback.claim":"39685784e5450054e95d97c1ec017c7b3ca780cff7d2c3e0d293bcd59066eaa4"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong sixth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","4a485a873c05bf76c37c34352f7b4035330bba8644f2d873305673a3627d2477")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=SIXTH:
                raise ValueError("wrong sixth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-07")
    if previous==FIFTH:
        ready=retry_path(first,FOURTH,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased fifth attempt")
        if xdc:
            checked(ready/"attempt.json",FIFTH)
            state=ready/"state"
            claims={"traffic-release.claim":"bd27eecdf1d22ff5b206dc68ea66ace712842829e31586c4e3850bcef5933ef6",
                    "load-entry.claim":"22b6da674211b471bf13b6a95c7696625678ba874921d398413977340d14615f",
                    "readback.claim":"720b1a4dbe49b441db11ad12329b83d43bb4e2821d3c7b63b037cf4e52a8d6a5"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong fifth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","7f0d37dc0990b57499350ec6a597810eb052260c55592b99e075ec14920a627b")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=24 or files.get("xdc/attempt.json")!=FIFTH:
                raise ValueError("wrong fifth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-06")
    if previous==FOURTH:
        ready=retry_path(first,THIRD,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased fourth attempt")
        if xdc:
            checked(ready/"attempt.json",FOURTH)
            state=ready/"state"
            claims={"traffic-release.claim":"35b2ce406ede5dd0d0be8d0a137b4c89d863ff5b24cad1be732bc6557c761858",
                    "load-entry.claim":"f833dd68082c982c5fce0c24c8c6505b26947804a922bc04887ac12ecd5756bc",
                    "readback.claim":"b4ae96569515d40daedafbdb4fb5914b050197ed08cfe04d918b6213888fdd34"}
            if state.resolve(strict=True)!=state or {p.name for p in state.iterdir()}!=set(claims):
                raise ValueError("wrong fourth attempt claims")
            for name,digest in claims.items():
                checked(state/name,digest)
        else:
            index=checked(ready/"evidence.sha256","979c1997314f63c5e8e851ad2d6dc2190193d04b788fa604cd76830569f17308")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=23 or files.get("xdc/attempt.json")!=FOURTH:
                raise ValueError("wrong fourth attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        stopped_inventory(first,xdc,"-05","3d866396234fe2540d6081cf7f4ced615db736fbccfc2a176d369597282bca2b",
                          "21eab6554e8ec53fbbafa88785269384faa56e6d84a6f1aced699f9c28c7e748")
        return first.with_name(first.name+"-05b")
    if previous==THIRD:
        ready=retry_path(first,SECOND,xdc=xdc)
        if ready.resolve(strict=True)!=ready:
            raise ValueError("aliased third attempt")
        if xdc:
            checked(ready/"attempt.json",THIRD)
            state=ready/"state"
            if state.resolve(strict=True)!=state or any(state.iterdir()):
                raise ValueError("unexpected third attempt claims")
        else:
            index=checked(ready/"evidence.sha256","5185f3f151dcb515617734d33d378990744615ad90a4cc7d5ae7533380f09fba")
            files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
            if len(files)!=7 or files.get("xdc/attempt.json")!=THIRD:
                raise ValueError("wrong third attempt lineage")
            for name,digest in files.items():
                checked(ready/name,digest)
        return first.with_name(first.name+"-04")
    second=second_path(first,xdc=xdc)
    if previous==PARENT:
        return second
    if previous!=SECOND or second.resolve(strict=True)!=second:
        raise ValueError("unexpected previous attempt")
    if xdc:
        checked(second/"attempt.json",SECOND)
    else:
        index=checked(second/"evidence.sha256","45101c8cb99ce29152f4384a03a31b5bbf0feb8b21179b140b3ed40b7a350664")
        files=dict(row.split("  ",1)[::-1] for row in index.decode("ascii").splitlines())
        if len(files)!=20 or files.get("xdc/attempt.json")!=SECOND:
            raise ValueError("wrong second attempt lineage")
        for name,digest in files.items():
            checked(second/name,digest)
        checked(second/"source-archive.json","bbf85cb4c18f7c3b9de55b625c14b49d9d7169dff24a5b28fd1ac04c9f66d9e0")
        checked(second/"destination-archive.json","b53c21c46bcef727274d28c96caa92c74694b1c76ebfee43008ef43d0c1aa561")
    # The original inventory ended before PREPARED, with no permit or start.
    stopped_inventory(first,xdc,"-03","fb00e1d90bc998561242ec2a92e26b491c0e8073ce06ca409a544b1055e16880",
                      "34b14d413aea96a79533303868605870ab0789538849a0a29874d315ecee4e00")
    stopped_inventory(first,xdc,"-03b","8bfa87b93b4933da1c320e063fc8e1fe70dc51d0f089407212de98ee719ce3f5",
                      "8039175084b94be7c380b81a8541655b7bc604ec2c68bbaec6b1529769b55e9c")
    stopped_inventory(first,xdc,"-03c","7cf9b66c9f0f1f4c5a06088464844e9408b85c38bcee02ff0c2bd1826df2b4f4",
                      "c9405b87aaa3b798f9681f55eaef6f14352fb7a5e4281d8c1b2864ca59f2ef22")
    return first.with_name(first.name+"-03d")


def stopped_inventory(first,xdc,suffix,remote,local):
    aborted=first.with_name(first.name+suffix)
    if aborted.resolve(strict=True)!=aborted:
        raise ValueError("aliased inventory")
    if xdc:
        checked(aborted/"attempt.json",remote)
        state=aborted/"state"
        if state.resolve(strict=True)!=state or any(state.iterdir()) or {p.name for p in aborted.iterdir()}!={"state","attempt.json"}:
            raise ValueError("inventory crossed preparation boundary")
    else:
        checked(aborted/"first.json",local)
        if {p.name for p in aborted.iterdir()}!={"first.json","archive.sha256","transport.stderr"}:
            raise ValueError("inventory crossed notification boundary")



def reserve(first,*,xdc=False,previous=PARENT):
    root=retry_path(first,previous,xdc=xdc)
    root.mkdir(mode=0o700,exist_ok=False)
    return root


def binding(message,previous=PARENT):
    expected={PARENT:2,SECOND:3,THIRD:4,FOURTH:5,FIFTH:6,SIXTH:7,SEVENTH:8,EIGHTH:9,NINTH:10,TENTH:11,ELEVENTH:12,TWELFTH:13,THIRTEENTH:14,FOURTEENTH:15,FIFTEENTH:16,SIXTEENTH:17,SEVENTEENTH:18,EIGHTEENTH:19,NINETEENTH:20,TWENTIETH:21,TWENTYFIRST:22,TWENTYSECOND:23,TWENTYTHIRD:24,TWENTYFOURTH:25,TWENTYFIFTH:26,TWENTYSIXTH:27,TWENTYSEVENTH:28,TWENTYEIGHTH:29}.get(previous)
    if type(message.get("attempt")) is not int or message["attempt"]!=expected or message.get("previous")!=previous:
        raise ValueError("wrong attempt identity")
